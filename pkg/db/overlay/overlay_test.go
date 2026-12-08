package overlay_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	containerregistry "github.com/google/go-containerregistry/pkg/registry"
	bolt "go.etcd.io/bbolt"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	dbAdd "github.com/MaineK00n/vuls2/pkg/db/add"
	dbCompress "github.com/MaineK00n/vuls2/pkg/db/compress"
	dbFetch "github.com/MaineK00n/vuls2/pkg/db/fetch"
	dbInit "github.com/MaineK00n/vuls2/pkg/db/init"
	dbOverlay "github.com/MaineK00n/vuls2/pkg/db/overlay"
	dbPush "github.com/MaineK00n/vuls2/pkg/db/push"
	"github.com/MaineK00n/vuls2/pkg/db/session"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
	dbUpdate "github.com/MaineK00n/vuls2/pkg/db/update"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	for p, content := range files {
		path := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s. error = %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s. error = %v", path, err)
		}
	}
	return root
}

func data(id, pkg string) string {
	return `{"id":"` + id + `","vulnerabilities":[{"content":{"id":"` + id + `"}}],"detections":[{"ecosystem":"eco:1","conditions":[{"criteria":{"operator":"OR","criterions":[{"type":"version","version":{"vulnerable":true,"package":{"type":"binary","binary":{"name":"` + pkg + `"}}}}]}}]}],"data_source":{"id":"source-a"}}`
}

// index reads the index of eco:1 for each package of want, from the db at
// dbpath read through overlay when it is not empty.
func index(t *testing.T, dbpath, overlay string, want map[string][]dataTypes.RootID) {
	t.Helper()

	s, err := (&session.Config{Type: "boltdb", Path: dbpath, Overlay: overlay, Options: session.StorageOptions{BoltDB: &bolt.Options{ReadOnly: true}}}).New()
	if err != nil {
		t.Fatalf("new db connection. error = %v", err)
	}
	if err := s.Storage().Open(); err != nil {
		t.Fatalf("open db connection. error = %v", err)
	}
	defer s.Storage().Close()

	for pkg, w := range want {
		got, err := s.Storage().GetIndex("eco:1", pkg)
		if w == nil {
			if !errors.Is(err, dbTypes.ErrNotFoundIndex) {
				t.Errorf("index %s of %s (overlay %q) error = %v, want %v", pkg, dbpath, overlay, err, dbTypes.ErrNotFoundIndex)
			}
			continue
		}
		if err != nil {
			t.Fatalf("get index %s of %s (overlay %q). error = %v", pkg, dbpath, overlay, err)
		}
		if diff := cmp.Diff(w, got); diff != "" {
			t.Errorf("index %s of %s (overlay %q) (-expected +got):\n%s", pkg, dbpath, overlay, diff)
		}
	}
}

func TestInitApply(t *testing.T) {
	oldRoot := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c1"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-a"),
		"data/CVE-2.json": data("CVE-2", "pkg-a"),
		"data/CVE-3.json": data("CVE-3", "pkg-c"),
	})
	newRoot := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c2"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-b"),
		"data/CVE-2.json": data("CVE-2", "pkg-a"),
		"data/CVE-4.json": data("CVE-4", "pkg-b"),
	})
	before := map[string][]dataTypes.RootID{"pkg-a": {"CVE-1", "CVE-2"}, "pkg-b": nil, "pkg-c": {"CVE-3"}}
	after := map[string][]dataTypes.RootID{"pkg-a": {"CVE-2"}, "pkg-b": {"CVE-1", "CVE-4"}, "pkg-c": nil}

	dir := t.TempDir()
	dbpath, basepath, overlaypath := filepath.Join(dir, "vuls.db"), filepath.Join(dir, "base.db"), filepath.Join(dir, "vuls.overlay.db")

	if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
		t.Fatalf("init db. error = %v", err)
	}
	if err := dbAdd.Add(oldRoot, dbAdd.WithDBPath(dbpath)); err != nil {
		t.Fatalf("add %s. error = %v", oldRoot, err)
	}
	bs, err := os.ReadFile(dbpath)
	if err != nil {
		t.Fatalf("read %s. error = %v", dbpath, err)
	}
	if err := os.WriteFile(basepath, bs, 0o600); err != nil {
		t.Fatalf("write %s. error = %v", basepath, err)
	}

	if err := dbOverlay.Init(overlaypath, dbOverlay.WithDBPath(dbpath)); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	if err := dbUpdate.Update(oldRoot, newRoot, dbUpdate.WithDBPath(dbpath), dbUpdate.WithOverlay(overlaypath)); err != nil {
		t.Fatalf("update with overlay. error = %v", err)
	}

	index(t, dbpath, "", after)
	index(t, basepath, "", before)
	index(t, basepath, overlaypath, after)

	// The base is not what the overlay holds: an update of it is refused.
	if err := dbUpdate.Update(newRoot, oldRoot, dbUpdate.WithDBPath(basepath), dbUpdate.WithOverlay(overlaypath)); err == nil {
		t.Fatal("update of a base whose overlay is not applied. error = nil, want an error")
	}

	if err := dbOverlay.Apply(overlaypath, dbOverlay.WithDBPath(basepath)); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	index(t, basepath, "", after)
	index(t, basepath, overlaypath, after)

	// Back to the old tree, through the base the overlay was applied to.
	if err := dbUpdate.Update(newRoot, oldRoot, dbUpdate.WithDBPath(basepath), dbUpdate.WithOverlay(overlaypath)); err != nil {
		t.Fatalf("update with overlay. error = %v", err)
	}
	index(t, basepath, "", before)

	// The overlay starts over on the db as it is now.
	if err := dbOverlay.Init(overlaypath, dbOverlay.WithDBPath(dbpath)); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	index(t, dbpath, overlaypath, after)
}

// TestPushFetch checks that an overlay is distributed as a db is: compressed,
// pushed and fetched by the same commands, then read over the base.
func TestPushFetch(t *testing.T) {
	// The in-memory network routes every host to the test server.
	ts := httptest.NewTestServer(t, containerregistry.New())
	originalTransport := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() {
		http.DefaultTransport = originalTransport
	})

	oldRoot := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c1"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-a"),
		"data/CVE-3.json": data("CVE-3", "pkg-c"),
	})
	newRoot := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c2"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-b"),
	})

	dir := t.TempDir()
	dbpath, basepath, overlaypath := filepath.Join(dir, "vuls.db"), filepath.Join(dir, "base.db"), filepath.Join(dir, "vuls.overlay.db")
	if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
		t.Fatalf("init db. error = %v", err)
	}
	if err := dbAdd.Add(oldRoot, dbAdd.WithDBPath(dbpath)); err != nil {
		t.Fatalf("add %s. error = %v", oldRoot, err)
	}
	bs, err := os.ReadFile(dbpath)
	if err != nil {
		t.Fatalf("read %s. error = %v", dbpath, err)
	}
	if err := os.WriteFile(basepath, bs, 0o600); err != nil {
		t.Fatalf("write %s. error = %v", basepath, err)
	}
	if err := dbOverlay.Init(overlaypath, dbOverlay.WithDBPath(dbpath)); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	if err := dbUpdate.Update(oldRoot, newRoot, dbUpdate.WithDBPath(dbpath), dbUpdate.WithOverlay(overlaypath)); err != nil {
		t.Fatalf("update with overlay. error = %v", err)
	}

	if err := dbCompress.Compress(dbCompress.WithDBPath(overlaypath)); err != nil {
		t.Fatalf("compress overlay. error = %v", err)
	}
	const image = "ghcr.io/example/vuls-db:overlay"
	if err := dbPush.Push(image, overlaypath+".zst", "token", dbPush.WithDigestWriter(io.Discard)); err != nil {
		t.Fatalf("push overlay. error = %v", err)
	}

	fetched := filepath.Join(t.TempDir(), "vuls.overlay.db")
	if err := dbFetch.Fetch(dbFetch.WithRepository(image), dbFetch.WithDBPath(fetched), dbFetch.WithNoProgress(true)); err != nil {
		t.Fatalf("fetch overlay. error = %v", err)
	}

	index(t, basepath, "", map[string][]dataTypes.RootID{"pkg-a": {"CVE-1"}, "pkg-b": nil, "pkg-c": {"CVE-3"}})
	index(t, basepath, fetched, map[string][]dataTypes.RootID{"pkg-a": nil, "pkg-b": {"CVE-1"}, "pkg-c": nil})
}

func TestInitApply_errors(t *testing.T) {
	dir := t.TempDir()
	dbpath := filepath.Join(dir, "vuls.db")
	if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
		t.Fatalf("init db. error = %v", err)
	}

	if err := dbOverlay.Init("", dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Init() error = nil, want an error")
	}
	if err := dbOverlay.Apply("", dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Apply() error = nil, want an error")
	}
	// A file that is not there, and is not created.
	missing := filepath.Join(dir, "vuls.overlay.db")
	if err := dbOverlay.Apply(missing, dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Apply() error = nil, want an error")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat %s error = %v, want %v: Apply() created it", missing, err, os.ErrNotExist)
	}

	// A db is not an overlay to start over, nor one to apply.
	other := filepath.Join(dir, "other.db")
	if err := dbInit.Init(dbInit.WithDBPath(other)); err != nil {
		t.Fatalf("init db. error = %v", err)
	}
	if err := dbOverlay.Init(other, dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Init() of a db error = nil, want an error")
	}
	if err := dbOverlay.Apply(other, dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Apply() of a db error = nil, want an error")
	}
	if err := dbOverlay.Init(dbpath, dbOverlay.WithDBPath(dbpath)); err == nil {
		t.Error("Init() of the db itself error = nil, want an error")
	}
}

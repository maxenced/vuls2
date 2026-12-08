package update_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/google/go-cmp/cmp"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	dbAdd "github.com/MaineK00n/vuls2/pkg/db/add"
	dbInit "github.com/MaineK00n/vuls2/pkg/db/init"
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

func TestUpdate(t *testing.T) {
	oldRoot := writeTree(t, map[string]string{
		"datasource.json":  `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c1"}}`,
		"data/CVE-1.json":  data("CVE-1", "pkg-a"),
		"data/CVE-2.json":  data("CVE-2", "pkg-a"),
		"data/CVE-3.json":  data("CVE-3", "pkg-c"),
		"README.md":        "old",
		"data/ignored.txt": "old",
	})
	newRoot := writeTree(t, map[string]string{
		"datasource.json":  `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c2"}}`,
		"data/CVE-1.json":  data("CVE-1", "pkg-b"),
		"data/CVE-2.json":  data("CVE-2", "pkg-a"),
		"data/CVE-4.json":  data("CVE-4", "pkg-b"),
		"README.md":        "new",
		"data/ignored.txt": "new",
	})

	// With the paths listed, the trees only need the files that differ.
	sparseOld := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c1"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-a"),
		"data/CVE-3.json": data("CVE-3", "pkg-c"),
	})
	sparseNew := writeTree(t, map[string]string{
		"datasource.json": `{"id":"source-a","extracted":{"url":"example.com/source-a","commit":"c2"}}`,
		"data/CVE-1.json": data("CVE-1", "pkg-b"),
		"data/CVE-4.json": data("CVE-4", "pkg-b"),
	})

	tests := []struct {
		name     string
		old, new string
		paths    []string
	}{
		{name: "trees compared", old: oldRoot, new: newRoot},
		{name: "paths listed", old: oldRoot, new: newRoot, paths: []string{"README.md", "data/CVE-1.json", "data/CVE-3.json", "data/CVE-4.json", "data/ignored.txt", "datasource.json"}},
		{name: "paths listed, trees of the listed files only", old: sparseOld, new: sparseNew, paths: []string{"data/CVE-1.json", "data/CVE-3.json", "data/CVE-4.json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbpath := filepath.Join(t.TempDir(), "vuls.db")
			if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
				t.Fatalf("init db. error = %v", err)
			}
			if err := dbAdd.Add(oldRoot, dbAdd.WithDBPath(dbpath)); err != nil {
				t.Fatalf("add %s. error = %v", oldRoot, err)
			}

			if err := dbUpdate.Update(tt.old, tt.new, dbUpdate.WithDBPath(dbpath), dbUpdate.WithPaths(tt.paths)); err != nil {
				t.Fatalf("Update() error = %v", err)
			}

			s, err := (&session.Config{Type: "boltdb", Path: dbpath, Options: session.StorageOptions{BoltDB: &bolt.Options{ReadOnly: true}}}).New()
			if err != nil {
				t.Fatalf("new db connection. error = %v", err)
			}
			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			for pkg, want := range map[string][]dataTypes.RootID{"pkg-a": {"CVE-2"}, "pkg-b": {"CVE-1", "CVE-4"}} {
				got, err := s.Storage().GetIndex("eco:1", pkg)
				if err != nil {
					t.Fatalf("get index %s. error = %v", pkg, err)
				}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("Update() index %s (-expected +got):\n%s", pkg, diff)
				}
			}
			if _, err := s.Storage().GetIndex("eco:1", "pkg-c"); !errors.Is(err, dbTypes.ErrNotFoundIndex) {
				t.Errorf("Update() index pkg-c error = %v, want %v", err, dbTypes.ErrNotFoundIndex)
			}
			if _, err := s.Storage().GetRoot("CVE-3"); !errors.Is(err, dbTypes.ErrNotFoundRoot) {
				t.Errorf("Update() root CVE-3 error = %v, want %v", err, dbTypes.ErrNotFoundRoot)
			}

			ds, err := s.Storage().GetDataSource(sourceTypes.SourceID("source-a"))
			if err != nil {
				t.Fatalf("get datasource. error = %v", err)
			}
			if ds.Extracted == nil || ds.Extracted.Commit != "c2" {
				t.Errorf("Update() datasource extracted = %+v, want commit %q", ds.Extracted, "c2")
			}
		})
	}
}

func TestUpdate_errors(t *testing.T) {
	a := writeTree(t, map[string]string{"datasource.json": `{"id":"source-a"}`, "data/CVE-1.json": data("CVE-1", "pkg-a")})
	b := writeTree(t, map[string]string{"datasource.json": `{"id":"source-b"}`})

	tests := []struct {
		name     string
		old, new string
	}{
		{name: "old repository missing", old: filepath.Join(t.TempDir(), "missing"), new: a},
		{name: "new repository missing", old: a, new: filepath.Join(t.TempDir(), "missing")},
		{name: "data source not in the db", old: b, new: b},
		{name: "repositories of two data sources", old: a, new: b},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbpath := filepath.Join(t.TempDir(), "vuls.db")
			if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
				t.Fatalf("init db. error = %v", err)
			}
			if err := dbAdd.Add(a, dbAdd.WithDBPath(dbpath)); err != nil {
				t.Fatalf("add %s. error = %v", a, err)
			}
			if err := dbUpdate.Update(tt.old, tt.new, dbUpdate.WithDBPath(dbpath)); err == nil {
				t.Error("Update() error = nil, want an error")
			}
		})
	}

	t.Run("overlay missing", func(t *testing.T) {
		dbpath := filepath.Join(t.TempDir(), "vuls.db")
		if err := dbInit.Init(dbInit.WithDBPath(dbpath)); err != nil {
			t.Fatalf("init db. error = %v", err)
		}
		if err := dbAdd.Add(a, dbAdd.WithDBPath(dbpath)); err != nil {
			t.Fatalf("add %s. error = %v", a, err)
		}

		overlay := filepath.Join(t.TempDir(), "vuls.overlay.db")
		if err := dbUpdate.Update(a, a, dbUpdate.WithDBPath(dbpath), dbUpdate.WithOverlay(overlay)); err == nil {
			t.Error("Update() error = nil, want an error")
		}
		if _, err := os.Stat(overlay); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat %s error = %v, want %v: Update() created it", overlay, err, os.ErrNotExist)
		}
	})
}

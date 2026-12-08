package boltdb_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	bolt "go.etcd.io/bbolt"

	kindTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack/kind"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/boltdb"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
)

// openDB opens the database at path, through the overlay when there is one.
// The connection is closed with the test, unless the test closed it before.
func openDB(t *testing.T, path, overlay string, readOnly bool, batchSize int) *boltdb.Connection {
	t.Helper()

	c := &boltdb.Connection{Config: &boltdb.Config{Path: path, OverlayPath: overlay, PutBatchSize: batchSize}}
	if readOnly {
		c.Config.Options = &bolt.Options{ReadOnly: true}
	}
	if err := c.Open(); err != nil {
		t.Fatalf("open db %s. error = %v", path, err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close db %s. error = %v", path, err)
		}
	})
	return c
}

func closeDB(t *testing.T, c *boltdb.Connection) {
	t.Helper()

	if err := c.Close(); err != nil {
		t.Fatalf("close db. error = %v", err)
	}
}

// createDB puts repos into a new database at path and closes it.
func createDB(t *testing.T, path string, batchSize int, repos ...*repo) {
	t.Helper()

	c := openDB(t, path, "", false, batchSize)
	if err := c.Initialize(); err != nil {
		t.Fatalf("initialize db. error = %v", err)
	}
	for _, r := range repos {
		if err := c.Put(r.dir()); err != nil {
			t.Fatalf("put %s. error = %v", r.source, err)
		}
	}
	closeDB(t, c)
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()

	bs, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s. error = %v", src, err)
	}
	if err := os.WriteFile(dst, bs, 0o600); err != nil {
		t.Fatalf("write %s. error = %v", dst, err)
	}
}

// read reads through c what the walkDB key k names, with the Get of its
// bucket. It returns nil for a bucket and for the metadata.
func read(c *boltdb.Connection, k string) (any, error) {
	switch p := strings.Split(k, " -> "); {
	case len(p) == 2 && p[0] == "capec":
		return c.GetCAPEC(p[1])
	case len(p) == 2 && p[0] == "cwe":
		return c.GetCWE(p[1])
	case len(p) == 2 && p[0] == "datasource":
		return c.GetDataSource(sourceTypes.SourceID(p[1]))
	case len(p) != 3:
		return nil, nil
	case p[0] == "vulnerability" && p[1] == "root":
		return c.GetRoot(dataTypes.RootID(p[2]))
	case p[0] == "vulnerability" && p[1] == "advisory":
		return c.GetAdvisory(advisoryContentTypes.AdvisoryID(p[2]))
	case p[0] == "vulnerability" && p[1] == "vulnerability":
		return c.GetVulnerability(vulnerabilityContentTypes.VulnerabilityID(p[2]))
	case p[0] == "attack":
		return c.GetAttack(kindTypes.Kind(p[1]), p[2])
	case p[1] == "index":
		return c.GetIndex(ecosystemTypes.Ecosystem(p[0]), p[2])
	case p[1] == "detection":
		return c.GetDetection(ecosystemTypes.Ecosystem(p[0]), dataTypes.RootID(p[2]))
	case p[1] == "kb":
		return c.GetMicrosoftKB(p[2])
	default:
		return nil, fmt.Errorf("unexpected key %q", k)
	}
}

// diffRead compares what want and got answer for every key of keys, and for
// the two lists a database gives: values, and errors by their message.
func diffRead(t *testing.T, want, got *boltdb.Connection, keys []string) []string {
	t.Helper()

	message := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}

	var diffs []string
	for _, k := range keys {
		wv, werr := read(want, k)
		gv, gerr := read(got, k)
		if message(werr) != message(gerr) {
			diffs = append(diffs, fmt.Sprintf("%q: error = %v, want %v", k, gerr, werr))
			continue
		}
		if diff := cmp.Diff(wv, gv); diff != "" {
			diffs = append(diffs, fmt.Sprintf("%q (-expected +got):\n%s", k, diff))
		}
	}

	we, werr := want.GetEcosystems()
	ge, gerr := got.GetEcosystems()
	if message(werr) != message(gerr) {
		diffs = append(diffs, fmt.Sprintf("GetEcosystems() error = %v, want %v", gerr, werr))
	}
	if diff := cmp.Diff(we, ge); diff != "" {
		diffs = append(diffs, fmt.Sprintf("GetEcosystems() (-expected +got):\n%s", diff))
	}

	wd, werr := want.GetDataSources()
	gd, gerr := got.GetDataSources()
	if message(werr) != message(gerr) {
		diffs = append(diffs, fmt.Sprintf("GetDataSources() error = %v, want %v", gerr, werr))
	}
	if diff := cmp.Diff(wd, gd); diff != "" {
		diffs = append(diffs, fmt.Sprintf("GetDataSources() (-expected +got):\n%s", diff))
	}

	return diffs
}

func walk(t *testing.T, c *boltdb.Connection) map[string][]byte {
	t.Helper()

	m, err := walkDB(c.Conn())
	if err != nil {
		t.Fatalf("walk db. error = %v", err)
	}
	// The values are only valid while the database is open.
	for k, v := range m {
		m[k] = slices.Clone(v)
	}
	return m
}

// TestConnection_Overlay_random updates a database that has an overlay, over
// random trees, and checks the two ways the overlay is used: the base read
// through it answers as the updated database does, and the base it is
// applied to is the updated database byte for byte.
func TestConnection_Overlay_random(t *testing.T) {
	for seed := range uint64(300) {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 1))

			olds, news := randomSources(t, r)
			batchSize := r.IntN(3)

			dir := t.TempDir()
			dbpath, basepath, overlaypath := filepath.Join(dir, "vuls.db"), filepath.Join(dir, "base.db"), filepath.Join(dir, "overlay.db")

			createDB(t, dbpath, batchSize, olds...)
			copyFile(t, dbpath, basepath)

			c := openDB(t, dbpath, overlaypath, false, batchSize)
			if err := c.InitOverlay(); err != nil {
				t.Fatalf("Connection.InitOverlay() error = %v", err)
			}
			for _, i := range r.Perm(len(olds)) {
				if news[i] == olds[i] {
					continue
				}
				// Now and then, as another run of the command.
				if r.IntN(2) == 0 {
					closeDB(t, c)
					c = openDB(t, dbpath, overlaypath, false, batchSize)
				}
				if err := c.Update(dbTypes.SourceUpdate{Old: olds[i].files, New: news[i].files, Order: order(olds...)}); err != nil {
					t.Fatalf("Connection.Update() %s error = %v", olds[i].source, err)
				}
			}
			closeDB(t, c)

			updated := openDB(t, dbpath, "", true, 0)
			if diffs := diffDB(t, buildDB(t, batchSize, news...), updated); len(diffs) > 0 {
				t.Fatalf("Connection.Update() differs from a database built from the new trees:\n%s", strings.Join(diffs, "\n"))
			}

			base := openDB(t, basepath, "", true, 0)
			keys := slices.Sorted(maps.Keys(walk(t, base)))
			keys = append(keys, slices.Sorted(maps.Keys(walk(t, updated)))...)
			slices.Sort(keys)
			keys = slices.Compact(keys)
			closeDB(t, base)

			layered := openDB(t, basepath, overlaypath, true, 0)
			if diffs := diffRead(t, updated, layered, keys); len(diffs) > 0 {
				t.Errorf("the base read through the overlay differs from the updated database:\n%s", strings.Join(diffs, "\n"))
			}
			closeDB(t, layered)

			applied := openDB(t, basepath, overlaypath, false, 0)
			for range 2 {
				if err := applied.ApplyOverlay(); err != nil {
					t.Fatalf("Connection.ApplyOverlay() error = %v", err)
				}
				if diff := cmp.Diff(walk(t, updated), walk(t, applied)); diff != "" {
					t.Fatalf("the base the overlay is applied to differs from the updated database (-expected +got):\n%s", diff)
				}
			}
			// What the overlay holds is in the database: it reads the same.
			if diffs := diffRead(t, updated, applied, keys); len(diffs) > 0 {
				t.Errorf("the database read through the overlay it holds differs from the updated database:\n%s", strings.Join(diffs, "\n"))
			}
		})
	}
}

func TestConnection_Overlay(t *testing.T) {
	sources := func(t *testing.T) (olds, news []*repo) {
		t.Helper()
		return []*repo{
			newRepo(t, "source-a", "c1").
				data("data/CVE-1.json", "CVE-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")).
				data("data/CVE-2.json", "CVE-2", nil, []string{"CVE-2"}, detection("eco:2", "pkg-b")),
			newRepo(t, "source-b", "c1").
				data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-a", "pkg-c")),
		}, []*repo{
			// eco:2 loses its only root, eco:3 comes.
			newRepo(t, "source-a", "c2").
				data("data/CVE-1.json", "CVE-1", []string{"ADV-1|v2"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")).
				data("data/CVE-3.json", "CVE-3", nil, []string{"CVE-3"}, detection("eco:3", "pkg-d")),
			newRepo(t, "source-b", "c2").
				data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-c")),
		}
	}
	setup := func(t *testing.T) (dbpath, basepath, overlaypath string, olds, news []*repo) {
		t.Helper()
		dir := t.TempDir()
		dbpath, basepath, overlaypath = filepath.Join(dir, "vuls.db"), filepath.Join(dir, "base.db"), filepath.Join(dir, "overlay.db")
		olds, news = sources(t)
		createDB(t, dbpath, 0, olds...)
		copyFile(t, dbpath, basepath)
		return dbpath, basepath, overlaypath, olds, news
	}
	update := func(t *testing.T, c *boltdb.Connection, olds, news []*repo, is ...int) {
		t.Helper()
		for _, i := range is {
			if err := c.Update(dbTypes.SourceUpdate{Old: olds[i].files, New: news[i].files, Order: order(olds...)}); err != nil {
				t.Fatalf("Connection.Update() %s error = %v", olds[i].source, err)
			}
		}
	}

	t.Run("a key and a bucket that are gone", func(t *testing.T) {
		dbpath, basepath, overlaypath, olds, news := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		update(t, c, olds, news, 0, 1)
		closeDB(t, c)

		layered := openDB(t, basepath, overlaypath, true, 0)
		if _, err := layered.GetRoot("CVE-2"); !errors.Is(err, dbTypes.ErrNotFoundRoot) {
			t.Errorf("GetRoot(CVE-2) error = %v, want %v", err, dbTypes.ErrNotFoundRoot)
		}
		if _, err := layered.GetIndex("eco:2", "pkg-b"); !errors.Is(err, dbTypes.ErrNotFoundEcosystem) {
			t.Errorf("GetIndex(eco:2, pkg-b) error = %v, want %v", err, dbTypes.ErrNotFoundEcosystem)
		}
		if _, err := layered.GetIndex("eco:1", "pkg-b"); !errors.Is(err, dbTypes.ErrNotFoundIndex) {
			t.Errorf("GetIndex(eco:1, pkg-b) error = %v, want %v", err, dbTypes.ErrNotFoundIndex)
		}
		got, err := layered.GetIndex("eco:3", "pkg-d")
		if err != nil {
			t.Fatalf("GetIndex(eco:3, pkg-d) error = %v", err)
		}
		if diff := cmp.Diff([]dataTypes.RootID{"CVE-3"}, got); diff != "" {
			t.Errorf("GetIndex(eco:3, pkg-d) (-expected +got):\n%s", diff)
		}
		got, err = layered.GetIndex("eco:1", "pkg-a")
		if err != nil {
			t.Fatalf("GetIndex(eco:1, pkg-a) error = %v", err)
		}
		if diff := cmp.Diff([]dataTypes.RootID{"CVE-1"}, got); diff != "" {
			t.Errorf("GetIndex(eco:1, pkg-a) (-expected +got):\n%s", diff)
		}
		es, err := layered.GetEcosystems()
		if err != nil {
			t.Fatalf("GetEcosystems() error = %v", err)
		}
		if diff := cmp.Diff([]ecosystemTypes.Ecosystem{"eco:1", "eco:3"}, es); diff != "" {
			t.Errorf("GetEcosystems() (-expected +got):\n%s", diff)
		}
	})

	t.Run("an overlay that only holds what changed", func(t *testing.T) {
		dbpath, _, overlaypath, olds, news := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		// source-b: CVE-1 no longer has pkg-a from it, which source-a still
		// has, so the index does not change.
		update(t, c, olds, news, 1)
		closeDB(t, c)

		overlay := openDB(t, overlaypath, "", true, 0)
		got := slices.Sorted(maps.Keys(walk(t, overlay)))
		want := []string{
			"datasource",
			"datasource -> source-b",
			"eco:1",
			"eco:1 -> detection",
			"eco:1 -> detection -> CVE-1",
			"metadata",
			"metadata -> db",
			"metadata -> overlay",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("overlay keys (-expected +got):\n%s", diff)
		}
	})

	t.Run("the overlay of another base", func(t *testing.T) {
		dbpath, _, overlaypath, olds, _ := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		closeDB(t, c)

		otherpath := filepath.Join(t.TempDir(), "other.db")
		createDB(t, otherpath, 0, olds...)

		ro := &boltdb.Connection{Config: &boltdb.Config{Path: otherpath, OverlayPath: overlaypath, Options: &bolt.Options{ReadOnly: true}}}
		if err := ro.Open(); err == nil {
			_ = ro.Close()
			t.Fatal("Connection.Open() error = nil, want an error")
		}

		// A connection that can write opens, to start the overlay over.
		rw := openDB(t, otherpath, overlaypath, false, 0)
		if _, err := rw.GetRoot("CVE-1"); err == nil {
			t.Error("GetRoot(CVE-1) error = nil, want an error")
		}
		if err := rw.Update(dbTypes.SourceUpdate{Old: olds[0].files, New: olds[0].files}); err == nil {
			t.Error("Connection.Update() error = nil, want an error")
		}
		if err := rw.ApplyOverlay(); err == nil {
			t.Error("Connection.ApplyOverlay() error = nil, want an error")
		}
		if err := rw.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		if _, err := rw.GetRoot("CVE-1"); err != nil {
			t.Errorf("GetRoot(CVE-1) error = %v", err)
		}
	})

	t.Run("a file that is not an overlay", func(t *testing.T) {
		dbpath, basepath, _, _, _ := setup(t)

		c := &boltdb.Connection{Config: &boltdb.Config{Path: dbpath, OverlayPath: basepath, Options: &bolt.Options{ReadOnly: true}}}
		if err := c.Open(); err == nil {
			_ = c.Close()
			t.Fatal("Connection.Open() error = nil, want an error")
		}

		c = &boltdb.Connection{Config: &boltdb.Config{Path: dbpath, OverlayPath: filepath.Join(t.TempDir(), "missing.db"), Options: &bolt.Options{ReadOnly: true}}}
		if err := c.Open(); err == nil {
			_ = c.Close()
			t.Fatal("Connection.Open() error = nil, want an error")
		}
	})

	t.Run("an overlay that is not applied", func(t *testing.T) {
		dbpath, basepath, overlaypath, olds, news := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		update(t, c, olds, news, 0)
		closeDB(t, c)

		// The base does not hold what the overlay does: an update would
		// read the base alone.
		b := openDB(t, basepath, overlaypath, false, 0)
		if err := b.Update(dbTypes.SourceUpdate{Old: olds[1].files, New: news[1].files, Order: order(olds...)}); err == nil {
			t.Fatal("Connection.Update() error = nil, want an error")
		}
		if err := b.ApplyOverlay(); err != nil {
			t.Fatalf("Connection.ApplyOverlay() error = %v", err)
		}
		update(t, b, olds, news, 1)
		closeDB(t, b)

		if diffs := diffDB(t, buildDB(t, 0, news...), openDB(t, basepath, "", true, 0)); len(diffs) > 0 {
			t.Errorf("the base, the overlay applied then updated, differs from a database built from the new trees:\n%s", strings.Join(diffs, "\n"))
		}
	})

	t.Run("the keys of a bucket, in order", func(t *testing.T) {
		dbpath, basepath, overlaypath, _, _ := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		closeDB(t, c)

		// What no update writes: a data source the base does not have,
		// before, between and after the ones it has, and one that is gone.
		odb, err := bolt.Open(overlaypath, 0o600, nil)
		if err != nil {
			t.Fatalf("open overlay. error = %v", err)
		}
		if err := odb.Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucketIfNotExists([]byte("datasource"))
			if err != nil {
				return err
			}
			for _, id := range []string{"source-0", "source-aa", "source-c"} {
				if err := b.Put([]byte(id), fmt.Appendf(nil, `{"id":%q}`, id)); err != nil {
					return err
				}
			}
			return b.Put([]byte("source-b"), []byte{0x00})
		}); err != nil {
			t.Fatalf("write overlay. error = %v", err)
		}
		if err := odb.Close(); err != nil {
			t.Fatalf("close overlay. error = %v", err)
		}

		layered := openDB(t, basepath, overlaypath, true, 0)
		ds, err := layered.GetDataSources()
		if err != nil {
			t.Fatalf("GetDataSources() error = %v", err)
		}
		var got []sourceTypes.SourceID
		for _, d := range ds {
			got = append(got, d.ID)
		}
		if diff := cmp.Diff([]sourceTypes.SourceID{"source-0", "source-a", "source-aa", "source-c"}, got); diff != "" {
			t.Errorf("GetDataSources() (-expected +got):\n%s", diff)
		}
		if _, err := layered.GetDataSource("source-b"); !errors.Is(err, dbTypes.ErrNotFoundDataSource) {
			t.Errorf("GetDataSource(source-b) error = %v, want %v", err, dbTypes.ErrNotFoundDataSource)
		}
	})

	t.Run("put", func(t *testing.T) {
		dbpath, _, overlaypath, _, _ := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		if err := c.Put(newRepo(t, "source-c", "c1").dir()); err == nil {
			t.Error("Connection.Put() error = nil, want an error")
		}
	})

	t.Run("without an overlay", func(t *testing.T) {
		dbpath, _, _, _, _ := setup(t)

		c := openDB(t, dbpath, "", false, 0)
		if err := c.InitOverlay(); err == nil {
			t.Error("Connection.InitOverlay() error = nil, want an error")
		}
		if err := c.ApplyOverlay(); err == nil {
			t.Error("Connection.ApplyOverlay() error = nil, want an error")
		}
	})
}

// TestConnection_Update_interrupted fails each write of an Update in turn,
// once the overlay took it when there is one, as a commit of the database
// that fails or a process that is killed does. The Update is finished by
// running it again, and no other is run before.
func TestConnection_Update_interrupted(t *testing.T) {
	injected := errors.New("injected")

	for seed := range uint64(12) {
		for _, withOverlay := range []bool{false, true} {
			t.Run(fmt.Sprintf("seed=%d/overlay=%t", seed, withOverlay), func(t *testing.T) {
				r := rand.New(rand.NewPCG(seed, 2))

				olds, news := randomSources(t, r)
				i := slices.IndexFunc(olds, func(o *repo) bool { return !slices.Contains(news, o) })
				if i < 0 {
					t.Skip("no data source to update")
				}

				u := dbTypes.SourceUpdate{Old: olds[i].files, New: news[i].files, Order: order(olds...)}
				// Another update of the data source: to a tree without a file.
				other := dbTypes.SourceUpdate{Old: olds[i].files, New: newRepo(t, string(olds[i].source), "c9").files, Order: order(olds...)}

				wants := slices.Clone(olds)
				wants[i] = news[i]
				want := buildDB(t, 1, wants...)

				for k := 0; ; k++ {
					dir := t.TempDir()
					dbpath, basepath, overlaypath := filepath.Join(dir, "vuls.db"), filepath.Join(dir, "base.db"), ""
					if withOverlay {
						overlaypath = filepath.Join(dir, "overlay.db")
					}
					createDB(t, dbpath, 1, olds...)
					copyFile(t, dbpath, basepath)

					c := openDB(t, dbpath, overlaypath, false, 1)
					if withOverlay {
						if err := c.InitOverlay(); err != nil {
							t.Fatalf("Connection.InitOverlay() error = %v", err)
						}
					}

					n := 0
					c.SetAfterMirror(func() error {
						n++
						if n == k+1 {
							return injected
						}
						return nil
					})
					err := c.Update(u)
					c.SetAfterMirror(nil)
					if err == nil {
						if k == 0 {
							t.Fatal("Connection.Update() error = nil, want the write that fails")
						}
						closeDB(t, c)
						break
					}
					if !errors.Is(err, injected) {
						t.Fatalf("Connection.Update() write %d error = %v", k, err)
					}

					// Now and then, as another run of the command.
					if k%2 == 1 {
						closeDB(t, c)
						c = openDB(t, dbpath, overlaypath, false, 1)
					}

					// The first write fails with nothing written, unless the
					// overlay took it.
					if k > 0 || withOverlay {
						if err := c.Update(other); err == nil || !strings.Contains(err.Error(), "did not finish") {
							t.Fatalf("Connection.Update() write %d, another update error = %v, want it refused as one did not finish", k, err)
						}
					}

					if withOverlay {
						// A base the overlay is applied to as it is now is
						// the database as it is now: to be finished as well.
						base2, overlay2 := filepath.Join(dir, "base2.db"), filepath.Join(dir, "overlay2.db")
						copyFile(t, basepath, base2)
						copyFile(t, overlaypath, overlay2)
						b := openDB(t, base2, overlay2, false, 1)
						if err := b.ApplyOverlay(); err != nil {
							t.Fatalf("Connection.ApplyOverlay() write %d error = %v", k, err)
						}
						closeDB(t, b)
						// Without the overlay as well: what the update that
						// did not finish left is in the database.
						for _, o := range []string{"", overlay2} {
							b = openDB(t, base2, o, false, 1)
							if err := b.Update(other); err == nil {
								t.Fatalf("Connection.Update() write %d, another update of the base the overlay is applied to (overlay %q) error = nil, want an error", k, o)
							}
							if o == "" {
								closeDB(t, b)
							}
						}
						if err := b.Update(u); err != nil {
							t.Fatalf("Connection.Update() write %d, of the base the overlay is applied to error = %v", k, err)
						}
						closeDB(t, b)
						if diffs := diffDB(t, want, openDB(t, base2, "", true, 0)); len(diffs) > 0 {
							t.Fatalf("write %d: the base the overlay is applied to, then updated, differs from a database built from the new trees:\n%s", k, strings.Join(diffs, "\n"))
						}
					}

					if err := c.Update(u); err != nil {
						t.Fatalf("Connection.Update() write %d, again error = %v", k, err)
					}
					closeDB(t, c)

					updated := openDB(t, dbpath, "", true, 0)
					if diffs := diffDB(t, want, updated); len(diffs) > 0 {
						t.Fatalf("write %d: Connection.Update() run again differs from a database built from the new trees:\n%s", k, strings.Join(diffs, "\n"))
					}
					if withOverlay {
						keys := slices.Sorted(maps.Keys(walk(t, updated)))
						layered := openDB(t, basepath, overlaypath, true, 0)
						if diffs := diffRead(t, updated, layered, keys); len(diffs) > 0 {
							t.Fatalf("write %d: the base read through the overlay differs from the updated database:\n%s", k, strings.Join(diffs, "\n"))
						}
						closeDB(t, layered)

						applied := openDB(t, basepath, overlaypath, false, 0)
						if err := applied.ApplyOverlay(); err != nil {
							t.Fatalf("Connection.ApplyOverlay() write %d error = %v", k, err)
						}
						if diff := cmp.Diff(walk(t, updated), walk(t, applied)); diff != "" {
							t.Fatalf("write %d: the base the overlay is applied to differs from the updated database (-expected +got):\n%s", k, diff)
						}
						closeDB(t, applied)
					}
					closeDB(t, updated)
				}
			})
		}
	}
}

func TestConnection_Overlay_misuse(t *testing.T) {
	a1 := newRepo(t, "source-a", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-a"))
	a2 := newRepo(t, "source-a", "c2").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-b"))
	setup := func(t *testing.T) (dbpath, overlaypath string) {
		t.Helper()
		dir := t.TempDir()
		dbpath, overlaypath = filepath.Join(dir, "vuls.db"), filepath.Join(dir, "overlay.db")
		createDB(t, dbpath, 0, a1)
		return dbpath, overlaypath
	}

	t.Run("a database given as the overlay to start", func(t *testing.T) {
		dbpath, _ := setup(t)
		otherpath := filepath.Join(t.TempDir(), "other.db")
		createDB(t, otherpath, 0, a2)
		before, err := os.ReadFile(otherpath)
		if err != nil {
			t.Fatalf("read %s. error = %v", otherpath, err)
		}

		c := openDB(t, dbpath, otherpath, false, 0)
		if err := c.InitOverlay(); err == nil {
			t.Error("Connection.InitOverlay() error = nil, want an error")
		}
		closeDB(t, c)

		after, err := os.ReadFile(otherpath)
		if err != nil {
			t.Fatalf("read %s. error = %v", otherpath, err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("Connection.InitOverlay() wrote to %s, a database", otherpath)
		}
	})

	t.Run("the database given as its overlay", func(t *testing.T) {
		dbpath, _ := setup(t)
		link := filepath.Join(t.TempDir(), "link.db")
		if err := os.Symlink(dbpath, link); err != nil {
			t.Fatalf("symlink %s. error = %v", link, err)
		}

		for _, overlaypath := range []string{dbpath, link} {
			c := &boltdb.Connection{Config: &boltdb.Config{Path: dbpath, OverlayPath: overlaypath}}
			if err := c.Open(); err == nil {
				_ = c.Close()
				t.Errorf("Connection.Open() with overlay %s error = nil, want an error", overlaypath)
			}
		}
		// And the database is not left locked.
		closeDB(t, openDB(t, dbpath, "", false, 0))
	})

	t.Run("an overlay to start while an update did not finish", func(t *testing.T) {
		dbpath, overlaypath := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		closeDB(t, c)

		// Without the overlay, and the second of its three writes fails.
		c = openDB(t, dbpath, "", false, 0)
		n := 0
		c.SetAfterMirror(func() error {
			if n++; n == 2 {
				return errors.New("injected")
			}
			return nil
		})
		if err := c.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err == nil {
			t.Fatal("Connection.Update() error = nil, want the write that fails")
		}
		closeDB(t, c)

		c = openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err == nil {
			t.Fatal("Connection.InitOverlay() error = nil, want an error")
		}
		// With the overlay, it is not the update that did not finish: the
		// overlay would miss what was written without it.
		if err := c.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err == nil || !strings.Contains(err.Error(), "did not finish") {
			t.Fatalf("Connection.Update() with the overlay error = %v, want it refused as one did not finish", err)
		}
		closeDB(t, c)

		c = openDB(t, dbpath, "", false, 0)
		if err := c.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err != nil {
			t.Fatalf("Connection.Update() again error = %v", err)
		}
		closeDB(t, c)

		c = openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
	})

	t.Run("an update without a file to apply whose last write fails", func(t *testing.T) {
		dbpath, overlaypath := setup(t)
		// The same files at another commit.
		a1b := newRepo(t, "source-a", "c1b").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-a"))
		u := dbTypes.SourceUpdate{Old: a1.files, New: a1b.files}

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		n := 0
		c.SetAfterMirror(func() error {
			if n++; n == 2 {
				return errors.New("injected")
			}
			return nil
		})
		if err := c.Update(u); err == nil {
			t.Fatal("Connection.Update() error = nil, want the write that fails")
		}
		closeDB(t, c)

		// The overlay took the write, the database did not.
		c = openDB(t, dbpath, overlaypath, false, 0)
		if err := c.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err == nil || !strings.Contains(err.Error(), "did not finish") {
			t.Fatalf("Connection.Update() to another tree error = %v, want it refused as one did not finish", err)
		}
		if err := c.Update(u); err != nil {
			t.Fatalf("Connection.Update() again error = %v", err)
		}
		closeDB(t, c)
		if diffs := diffDB(t, buildDB(t, 0, a1b), openDB(t, dbpath, "", true, 0)); len(diffs) > 0 {
			t.Errorf("Connection.Update() run again differs from a database built from the new tree:\n%s", strings.Join(diffs, "\n"))
		}
	})

	t.Run("a write that does not go to the overlay", func(t *testing.T) {
		dbpath, overlaypath := setup(t)

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		before := walk(t, c)

		if err := c.Put(newRepo(t, "source-b", "c1").dir()); err == nil {
			t.Error("Connection.Put() error = nil, want an error")
		}
		if err := c.PutMetadata(dbTypes.Metadata{SchemaVersion: boltdb.SchemaVersion}); err == nil {
			t.Error("Connection.PutMetadata() error = nil, want an error")
		}
		if err := c.DeleteAll(); err == nil {
			t.Error("Connection.DeleteAll() error = nil, want an error")
		}
		if err := c.Initialize(); err == nil {
			t.Error("Connection.Initialize() error = nil, want an error")
		}
		if diff := cmp.Diff(before, walk(t, c)); diff != "" {
			t.Errorf("the database changed (-expected +got):\n%s", diff)
		}

		// A database that is not initialized yet, which nothing but the
		// overlay would stop.
		dir := t.TempDir()
		e := openDB(t, filepath.Join(dir, "empty.db"), filepath.Join(dir, "overlay.db"), false, 0)
		if err := e.Initialize(); err == nil {
			t.Error("Connection.Initialize() of an empty database error = nil, want an error")
		}
		if got := walk(t, e); len(got) > 0 {
			t.Errorf("Connection.Initialize() wrote %q", slices.Sorted(maps.Keys(got)))
		}
	})

	t.Run("another update while one did not finish", func(t *testing.T) {
		dbpath, _ := setup(t)
		old := newRepo(t, "source-a", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-a"))
		new := newRepo(t, "source-a", "c2").
			data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-b")).
			data("data/CVE-2.json", "CVE-2", nil, []string{"CVE-2"}, detection("eco:1", "pkg-a"))
		// The same files at another commit, as the next one of the
		// repository may be.
		next := newRepo(t, "source-a", "c3")
		for p, f := range new.files {
			if p != "datasource.json" {
				next.files[p] = f
			}
		}
		paths := []string{"data/CVE-1.json", "data/CVE-2.json"}

		c := openDB(t, dbpath, "", false, 1)
		n := 0
		c.SetAfterMirror(func() error {
			if n++; n == 2 {
				return errors.New("injected")
			}
			return nil
		})
		if err := c.Update(dbTypes.SourceUpdate{Old: old.files, New: new.files, Paths: paths}); err == nil {
			t.Fatal("Connection.Update() error = nil, want the write that fails")
		}
		c.SetAfterMirror(nil)

		for name, u := range map[string]dbTypes.SourceUpdate{
			"other paths":    {Old: old.files, New: new.files, Paths: paths[:1]},
			"no path":        {Old: old.files, New: new.files, Paths: []string{}},
			"another commit": {Old: old.files, New: next.files, Paths: paths},
		} {
			if err := c.Update(u); err == nil || !strings.Contains(err.Error(), "did not finish") {
				t.Errorf("Connection.Update() with %s error = %v, want it refused as one did not finish", name, err)
			}
		}
		// The trees compared give the same paths: it is the same update.
		if err := c.Update(dbTypes.SourceUpdate{Old: old.files, New: new.files}); err != nil {
			t.Fatalf("Connection.Update() again error = %v", err)
		}
		if diffs := diffDB(t, buildDB(t, 1, new), c); len(diffs) > 0 {
			t.Errorf("Connection.Update() run again differs from a database built from the new tree:\n%s", strings.Join(diffs, "\n"))
		}
	})

	t.Run("a copy of the database that missed an update", func(t *testing.T) {
		dbpath, overlaypath := setup(t)
		a3 := newRepo(t, "source-a", "c3").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"}, detection("eco:1", "pkg-c"))

		c := openDB(t, dbpath, overlaypath, false, 0)
		if err := c.InitOverlay(); err != nil {
			t.Fatalf("Connection.InitOverlay() error = %v", err)
		}
		if err := c.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err != nil {
			t.Fatalf("Connection.Update() error = %v", err)
		}
		closeDB(t, c)
		stale := filepath.Join(t.TempDir(), "stale.db")
		copyFile(t, dbpath, stale)

		c = openDB(t, dbpath, overlaypath, false, 0)
		if err := c.Update(dbTypes.SourceUpdate{Old: a2.files, New: a3.files}); err != nil {
			t.Fatalf("Connection.Update() error = %v", err)
		}
		closeDB(t, c)

		// It reads as the database does through the overlay, which holds
		// what it missed, and is not updated before the overlay is applied.
		s := openDB(t, stale, overlaypath, false, 0)
		got, err := s.GetIndex("eco:1", "pkg-c")
		if err != nil {
			t.Fatalf("GetIndex(eco:1, pkg-c) error = %v", err)
		}
		if diff := cmp.Diff([]dataTypes.RootID{"CVE-1"}, got); diff != "" {
			t.Errorf("GetIndex(eco:1, pkg-c) (-expected +got):\n%s", diff)
		}
		if err := s.Update(dbTypes.SourceUpdate{Old: a2.files, New: a3.files}); err == nil {
			t.Fatal("Connection.Update() error = nil, want an error")
		}
		if err := s.ApplyOverlay(); err != nil {
			t.Fatalf("Connection.ApplyOverlay() error = %v", err)
		}
		closeDB(t, s)
		if diffs := diffDB(t, buildDB(t, 0, a3), openDB(t, stale, "", true, 0)); len(diffs) > 0 {
			t.Errorf("the copy the overlay is applied to differs from a database built from the new tree:\n%s", strings.Join(diffs, "\n"))
		}
	})
}

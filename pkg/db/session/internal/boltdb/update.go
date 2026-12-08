package boltdb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"

	attackTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack"
	kindTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack/kind"
	capecTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/capec"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/cwe"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/util"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
	"github.com/MaineK00n/vuls2/pkg/version"
)

// updateDirs are the directories of an extracted repository that Put reads,
// and so the only ones a change in makes a difference to the database.
var updateDirs = []string{"data", "microsoftkb", "attack", "capec", "cwe"}

// Update moves one data source the database already holds from the tree u.Old
// of its extracted repository to the tree u.New, by applying only the files
// that differ between the two. The database ends up holding what a database
// built from scratch with u.New in place of u.Old holds, without the other
// data sources being read from their repositories.
//
// u.Paths lists the files that differ, as slash-separated paths from the root
// of the repository (what git diff --no-renames --name-only prints between
// the two commits). A renamed file must be listed under both names: with only
// the new one, what the old one held stays in the database. Paths outside the
// directories Put reads, and files that are the same in both trees, are
// skipped; a listed file that neither tree has is an error. With a nil
// u.Paths, the two trees are walked and compared instead.
//
// The database must hold the data source as of u.Old, or as of u.New already:
// the commits of the extracted repository in the datasource.json files tell
// when the database and the tree both give one, the whole file does
// otherwise.
//
// For each file, the entries of its data source are replaced in every value
// that merges several data sources (detection, advisory, vulnerability, kb,
// attack, capec, cwe) and removed from the ones the new file no longer names;
// the index and the vulnerability root, which are unions over the data
// sources, are then worked out again from the values left. What the data
// source held before comes from the database itself, so u.Old is read only to
// learn which root, kb or catalog entry a removed or renamed file held.
//
// A vulnerability root lists its data sources from the last added to the
// first. A data source keeps its place in a root it is already in. In a root
// it joins, which a root that moves from one file to another is too, it is
// placed by u.Order, the IDs of the data sources in the order they were added
// (the order of the lock the database was built from). u.Order names every
// data source of the database, or none: without it the data source is listed
// first, as one added after the others would be, which is not where a
// database built from scratch lists it unless it was added last. The
// advisories, vulnerabilities and ecosystems the other
// data sources give a root are listed in ascending order, which is the order
// vuls-data-update writes them in.
//
// Writes are batched into transactions of up to Config.PutBatchSize files,
// removals first. Each transaction leaves the database consistent, and
// applying a file twice changes nothing, so an Update that failed part way
// is finished by running it again with the same trees, paths and overlay.
// Until then the database holds some files of u.New and some of u.Old, which
// metadata -> update records from the first write to the last: another
// Update is refused, as it would take the files already applied for the ones
// of u.Old. The data source's datasource.json and the metadata are written
// last.
func (c *Connection) Update(u dbTypes.SourceUpdate) error {
	batchSize := c.Config.PutBatchSize
	if batchSize <= 0 {
		batchSize = defaultPutBatchSize
	}

	if u.Old == nil || u.New == nil {
		return errors.New("old and new trees are required")
	}

	datasource, err := readDataSourceFS(u.New)
	if err != nil {
		return errors.Wrap(err, "read new data source")
	}
	old, err := readDataSourceFS(u.Old)
	if err != nil {
		return errors.Wrap(err, "read old data source")
	}
	if old.ID != datasource.ID {
		return errors.Errorf("unexpected data source. old: %q, new: %q", old.ID, datasource.ID)
	}
	if c.overlay != nil && c.overlayErr != nil {
		return c.overlayErr
	}

	rank := make(map[sourceTypes.SourceID]int, len(u.Order))
	for i, id := range u.Order {
		if _, ok := rank[id]; ok {
			return errors.Errorf("order names %q twice", id)
		}
		rank[id] = i
	}

	var (
		meta dbTypes.Metadata
		// What an Update that did not finish left in the database, and in
		// its overlay when the overlay took a write the database did not.
		unfinished, ahead *updateMarker
	)
	if err := c.conn.View(func(tx *bolt.Tx) error {
		sb := tx.Bucket([]byte("datasource"))
		if sb == nil {
			return errors.Errorf("%q is not exists", "datasource")
		}
		bs := sb.Get([]byte(datasource.ID))
		if bs == nil {
			return errors.Wrapf(dbTypes.ErrNotFoundDataSource, "%q not found", fmt.Sprintf("datasource -> %s", datasource.ID))
		}
		var stored datasourceTypes.DataSource
		if err := util.Unmarshal(bs, &stored); err != nil {
			return errors.Wrapf(err, "unmarshal %q", fmt.Sprintf("datasource -> %s", datasource.ID))
		}
		if err := checkLoaded(stored, old, datasource); err != nil {
			return err
		}

		// An ID the order does not name is most often one it misspells: the
		// data source would be placed first without a word.
		if len(rank) > 0 {
			var missing []string
			if err := sb.ForEach(func(k, _ []byte) error {
				if _, ok := rank[sourceTypes.SourceID(k)]; !ok {
					missing = append(missing, string(k))
				}
				return nil
			}); err != nil {
				return errors.Wrapf(err, "foreach %q", "datasource")
			}
			if len(missing) > 0 {
				return errors.Errorf("order does not name every data source of the database. not named: %q", missing)
			}
		}

		var err error
		meta, err = readMetadata(tx)
		if err != nil {
			return errors.Wrap(err, "read metadata")
		}
		unfinished, err = getUpdateMarker(tx)
		if err != nil {
			return errors.Wrap(err, "get update marker")
		}
		return nil
	}); err != nil {
		return errors.Wrap(err, "check database")
	}
	if c.overlay != nil {
		if err := c.overlay.View(func(tx *bolt.Tx) error {
			var err error
			ahead, err = getUpdateMarker(tx)
			return err
		}); err != nil {
			return errors.Wrapf(err, "get update marker of overlay %s", c.Config.OverlayPath)
		}
	}

	paths, err := func() ([]string, error) {
		if u.Paths == nil {
			return changedPaths(u.Old, u.New)
		}
		ps, err := cleanPaths(u.Paths)
		if err != nil {
			return nil, err
		}
		// A file listed by mistake (a path git quoted, a file the checkout
		// of the tree missed) must not pass for a file applied.
		for _, p := range ps {
			if err := checkListed(u, p); err != nil {
				return nil, err
			}
		}
		return ps, nil
	}()
	if err != nil {
		return errors.Wrap(err, "list changed paths")
	}

	dsbs, err := util.Marshal(datasource)
	if err != nil {
		return errors.Wrap(err, "marshal datasource")
	}
	marker := updateMarker{DataSource: datasource.ID, Digest: updateDigest(dsbs, c.overlay != nil, paths)}
	for _, m := range []*updateMarker{unfinished, ahead} {
		if m != nil && *m != marker {
			return errors.Errorf("an update of %q did not finish: run it again with the same trees, paths and overlay before another one", m.DataSource)
		}
	}
	if c.overlay != nil {
		// What the overlay holds is read from the database, not from it. The
		// database is one write behind when this update failed while it was
		// committing the last one, which the overlay had taken already.
		if !meta.LastModified.Equal(c.layer.modified) && (unfinished == nil || c.layer.previous.IsZero() || !meta.LastModified.Equal(c.layer.previous)) {
			return errors.Errorf("the database does not hold what its overlay does: apply the overlay first. db last modified: %s, overlay last modified: %s",
				meta.LastModified.Format(time.RFC3339Nano), c.layer.modified.Format(time.RFC3339Nano))
		}
	}

	// Removals first, over every path, before anything is put: a root that
	// moved from one file to another must lose its old file's entries before
	// it gets the new file's, whichever of the two paths comes first.
	var puts []string
	marked := unfinished != nil
	for batch := range slices.Chunk(paths, batchSize) {
		var ps []string
		if err := c.conn.Update(func(tx *bolt.Tx) error {
			// With the first write, so that an Update that writes nothing
			// leaves nothing.
			if !marked {
				if err := putUpdateMarker(tx, marker); err != nil {
					return errors.Wrap(err, "put update marker")
				}
			}

			st := newUpdateBatch(rank)
			for _, p := range batch {
				put, err := removeUpdatedFile(tx, st, u, p)
				if err != nil {
					return errors.Wrapf(err, "remove %s", p)
				}
				if put {
					ps = append(ps, p)
				}
			}
			if err := st.flush(tx); err != nil {
				return errors.Wrap(err, "flush")
			}
			return c.mirror(tx, st.touched, nil, time.Time{})
		}); err != nil {
			return errors.Wrap(err, "remove batch")
		}
		marked = true
		puts = append(puts, ps...)
	}

	for batch := range slices.Chunk(puts, batchSize) {
		if err := c.conn.Update(func(tx *bolt.Tx) error {
			st := newUpdateBatch(rank)
			for _, p := range batch {
				if err := putUpdatedFile(tx, st, u, p); err != nil {
					return errors.Wrapf(err, "put %s", p)
				}
			}
			if err := st.flush(tx); err != nil {
				return errors.Wrap(err, "flush")
			}
			return c.mirror(tx, st.touched, nil, time.Time{})
		}); err != nil {
			return errors.Wrap(err, "put batch")
		}
	}

	// With an overlay, the last write is the one a database that failed to
	// commit it is behind its overlay by: the marker tells that database from
	// a copy that missed a whole update, even when no file was applied.
	if !marked && c.overlay != nil {
		if err := c.conn.Update(func(tx *bolt.Tx) error {
			if err := putUpdateMarker(tx, marker); err != nil {
				return errors.Wrap(err, "put update marker")
			}
			return c.mirror(tx, nil, nil, time.Time{})
		}); err != nil {
			return errors.Wrap(err, "put update marker")
		}
	}

	if err := c.conn.Update(func(tx *bolt.Tx) error {
		previous, err := readMetadata(tx)
		if err != nil {
			return errors.Wrap(err, "read metadata")
		}

		if err := tx.Bucket([]byte("datasource")).Put([]byte(datasource.ID), dsbs); err != nil {
			return errors.Wrapf(err, "put %q", fmt.Sprintf("datasource -> %q", datasource.ID))
		}
		if err := tx.Bucket([]byte("metadata")).Delete([]byte("update")); err != nil {
			return errors.Wrapf(err, "delete %q", "metadata -> update")
		}

		metadata := dbTypes.Metadata{
			SchemaVersion: SchemaVersion,
			CreatedBy:     version.String(),
			LastModified:  time.Now().UTC(),
		}
		if err := putMetadata(tx, metadata); err != nil {
			return errors.Wrap(err, "put metadata")
		}

		return c.mirror(tx, map[overlayKey]struct{}{{path: "datasource", key: string(datasource.ID)}: {}}, &metadata, previous.LastModified)
	}); err != nil {
		return errors.Wrap(err, "put datasource and metadata")
	}

	return nil
}

// updateMarker is what metadata -> update holds while an Update has written
// to the database and has not finished: the data source it updates, and the
// SHA-256 of what it applies (datasource.json of the new tree, whether an
// overlay takes the writes, the paths).
type updateMarker struct {
	DataSource sourceTypes.SourceID `json:"data_source"`
	Digest     string               `json:"digest"`
}

func updateDigest(datasource []byte, overlay bool, paths []string) string {
	bs := append(slices.Clone(datasource), 0, 0)
	if overlay {
		bs[len(bs)-1] = 1
	}
	for _, p := range paths {
		bs = append(append(bs, 0), p...)
	}
	sum := sha256.Sum256(bs)
	return hex.EncodeToString(sum[:])
}

func getUpdateMarker(tx *bolt.Tx) (*updateMarker, error) {
	mb := tx.Bucket([]byte("metadata"))
	if mb == nil {
		return nil, errors.Errorf("%q is not exists", "metadata")
	}
	bs := mb.Get([]byte("update"))
	if bs == nil {
		return nil, nil
	}
	var m updateMarker
	if err := util.Unmarshal(bs, &m); err != nil {
		return nil, errors.Wrapf(err, "unmarshal %q", "metadata -> update")
	}
	return &m, nil
}

func putUpdateMarker(tx *bolt.Tx, m updateMarker) error {
	mb := tx.Bucket([]byte("metadata"))
	if mb == nil {
		return errors.Errorf("%q is not exists", "metadata")
	}
	bs, err := util.Marshal(m)
	if err != nil {
		return errors.Wrap(err, "marshal update marker")
	}
	if err := mb.Put([]byte("update"), bs); err != nil {
		return errors.Wrapf(err, "put %q", "metadata -> update")
	}
	return nil
}

// checkNoUpdateMarker fails on a database an Update did not finish on.
func checkNoUpdateMarker(tx *bolt.Tx) error {
	m, err := getUpdateMarker(tx)
	if err != nil {
		return errors.Wrap(err, "get update marker")
	}
	if m != nil {
		return errors.Errorf("an update of %q did not finish: run it again with the same trees, paths and overlay first", m.DataSource)
	}
	return nil
}

func readMetadata(tx *bolt.Tx) (dbTypes.Metadata, error) {
	mb := tx.Bucket([]byte("metadata"))
	if mb == nil {
		return dbTypes.Metadata{}, errors.Errorf("%q is not exists", "metadata")
	}
	bs := mb.Get([]byte("db"))
	if len(bs) == 0 {
		return dbTypes.Metadata{}, errors.Wrapf(dbTypes.ErrNotFoundMetadata, "%q not found", "metadata -> db")
	}
	var meta dbTypes.Metadata
	if err := util.Unmarshal(bs, &meta); err != nil {
		return dbTypes.Metadata{}, errors.Wrapf(err, "unmarshal %q", "metadata -> db")
	}
	return meta, nil
}

// checkLoaded checks that the database holds the data source as of the old
// tree, which Update reads what a changed file held from, or as of the new
// one already, as it does when an Update that finished is run again.
func checkLoaded(stored, old, new datasourceTypes.DataSource) error {
	for _, tree := range []datasourceTypes.DataSource{old, new} {
		same, err := sameTree(stored, tree)
		if err != nil {
			return err
		}
		if same {
			return nil
		}
	}

	describe := func(d datasourceTypes.DataSource) string {
		if d.Extracted != nil && d.Extracted.Commit != "" {
			return fmt.Sprintf("commit %s", d.Extracted.Commit)
		}
		return "no extracted commit"
	}
	return errors.Errorf("the database does not hold %q as of the old tree: update it from the tree it holds. db: %s, old: %s, new: %s",
		stored.ID, describe(stored), describe(old), describe(new))
}

// sameTree tells whether two datasource.json are of the same tree of an
// extracted repository: by its commit when both give one, as a whole
// otherwise.
func sameTree(x, y datasourceTypes.DataSource) (bool, error) {
	if x.Extracted != nil && y.Extracted != nil && x.Extracted.Commit != "" && y.Extracted.Commit != "" {
		return x.Extracted.Commit == y.Extracted.Commit, nil
	}
	xs, err := util.Marshal(x)
	if err != nil {
		return false, errors.Wrap(err, "marshal datasource")
	}
	ys, err := util.Marshal(y)
	if err != nil {
		return false, errors.Wrap(err, "marshal datasource")
	}
	return bytes.Equal(xs, ys), nil
}

// checkListed fails on a listed path that neither tree has a file at.
func checkListed(u dbTypes.SourceUpdate, p string) error {
	for _, fsys := range []fs.FS{u.New, u.Old} {
		switch _, err := fs.Stat(fsys, p); {
		case err == nil:
			return nil
		case !errors.Is(err, fs.ErrNotExist):
			return errors.Wrapf(err, "stat %s", p)
		}
	}
	return errors.Errorf("%s is in neither tree", p)
}

func readDataSourceFS(fsys fs.FS) (datasourceTypes.DataSource, error) {
	bs, err := fs.ReadFile(fsys, "datasource.json")
	if err != nil {
		return datasourceTypes.DataSource{}, errors.Wrapf(err, "read %s", "datasource.json")
	}

	var datasource datasourceTypes.DataSource
	if err := json.Unmarshal(bs, &datasource); err != nil {
		return datasourceTypes.DataSource{}, errors.Wrapf(err, "unmarshal %s", "datasource.json")
	}
	if datasource.ID == "" {
		return datasourceTypes.DataSource{}, errors.Errorf("datasource at %s has empty id", "datasource.json")
	}

	return datasource, nil
}

// updatedDir returns the directory of updateDirs that p is a JSON file of, or
// "" for a path Put does not read.
func updatedDir(p string) string {
	if path.Ext(p) != ".json" {
		return ""
	}
	dir, _, ok := strings.Cut(p, "/")
	if !ok || !slices.Contains(updateDirs, dir) {
		return ""
	}
	return dir
}

// cleanPaths returns the paths Update applies out of the ones it was given:
// sorted, without duplicates, and without the paths Put does not read.
func cleanPaths(paths []string) ([]string, error) {
	ps := make([]string, 0, len(paths))
	for _, p := range paths {
		if !fs.ValidPath(p) {
			return nil, errors.Errorf("unexpected path. expected: %q, actual: %q", "<slash-separated path from the repository root>", p)
		}
		if updatedDir(p) == "" {
			continue
		}
		ps = append(ps, p)
	}
	slices.Sort(ps)
	return slices.Compact(ps), nil
}

// changedPaths walks the directories Put reads in both trees and returns the
// JSON files that are in only one of them or differ between them, sorted.
func changedPaths(oldFS, newFS fs.FS) ([]string, error) {
	seen := make(map[string]struct{})
	for _, fsys := range []fs.FS{oldFS, newFS} {
		for _, dir := range updateDirs {
			if _, err := fs.Stat(fsys, dir); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return nil, errors.Wrapf(err, "stat %s", dir)
			}
			if err := fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && path.Ext(p) == ".json" {
					seen[p] = struct{}{}
				}
				return nil
			}); err != nil {
				return nil, errors.Wrapf(err, "walk %s", dir)
			}
		}
	}

	var paths []string
	for p := range seen {
		o, err := readUpdatedFile(oldFS, p)
		if err != nil {
			return nil, errors.Wrap(err, "read old")
		}
		n, err := readUpdatedFile(newFS, p)
		if err != nil {
			return nil, errors.Wrap(err, "read new")
		}
		if o == nil || n == nil || !bytes.Equal(o, n) {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	return paths, nil
}

// readUpdatedFile reads p, and returns nil for a file the tree does not have.
func readUpdatedFile(fsys fs.FS, p string) ([]byte, error) {
	bs, err := fs.ReadFile(fsys, p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrapf(err, "read %s", p)
	}
	if bs == nil {
		bs = []byte{}
	}
	return bs, nil
}

// updateBatch carries, over one transaction of Update, what is written once
// at its end rather than once per file: the root IDs to add to and remove
// from the index, and the buckets a removal may have left empty.
type updateBatch struct {
	rank map[sourceTypes.SourceID]int

	indexAdd pkgIndex
	indexDel pkgIndex

	ecosystems  map[ecosystemTypes.Ecosystem]struct{}
	attackKinds map[kindTypes.Kind]struct{}

	// touched has the keys the batch put or deleted, for the overlay.
	touched map[overlayKey]struct{}
}

func newUpdateBatch(rank map[sourceTypes.SourceID]int) *updateBatch {
	return &updateBatch{
		rank:        rank,
		indexAdd:    make(pkgIndex),
		indexDel:    make(pkgIndex),
		ecosystems:  make(map[ecosystemTypes.Ecosystem]struct{}),
		attackKinds: make(map[kindTypes.Kind]struct{}),
		touched:     make(map[overlayKey]struct{}),
	}
}

// touch records that key of the bucket at path may have been written.
func (st *updateBatch) touch(key string, path ...string) {
	st.touched[overlayKey{path: strings.Join(path, pathSeparator), key: key}] = struct{}{}
}

// put puts bs at key of b, the bucket at path, unless b holds it already.
func (st *updateBatch) put(b *bolt.Bucket, key string, bs []byte, path ...string) error {
	if bytes.Equal(b.Get([]byte(key)), bs) {
		return nil
	}
	st.touch(key, path...)
	return b.Put([]byte(key), bs)
}

// delete deletes key of b, the bucket at path, when b holds it.
func (st *updateBatch) delete(b *bolt.Bucket, key string, path ...string) error {
	if b.Get([]byte(key)) == nil {
		return nil
	}
	st.touch(key, path...)
	return b.Delete([]byte(key))
}

func (idx pkgIndex) add(eco ecosystemTypes.Ecosystem, pkg string, id dataTypes.RootID) {
	if _, ok := idx[eco]; !ok {
		idx[eco] = make(map[string]map[dataTypes.RootID]struct{})
	}
	if _, ok := idx[eco][pkg]; !ok {
		idx[eco][pkg] = make(map[dataTypes.RootID]struct{})
	}
	idx[eco][pkg][id] = struct{}{}
}

// flush writes the index changes of the batch, one read-modify-write per
// package, then deletes the buckets its removals left empty, so that the
// database has the buckets a database built from scratch has.
func (st *updateBatch) flush(tx *bolt.Tx) error {
	ecosystems := make(map[ecosystemTypes.Ecosystem]struct{})
	for eco := range st.indexAdd {
		ecosystems[eco] = struct{}{}
	}
	for eco := range st.indexDel {
		ecosystems[eco] = struct{}{}
	}
	for eco := range ecosystems {
		pkgs := make(map[string]struct{})
		for pkg := range st.indexAdd[eco] {
			pkgs[pkg] = struct{}{}
		}
		for pkg := range st.indexDel[eco] {
			pkgs[pkg] = struct{}{}
		}
		for pkg := range pkgs {
			if err := updateIndexEntry(tx, st, eco, pkg, st.indexAdd[eco][pkg], st.indexDel[eco][pkg]); err != nil {
				return errors.Wrapf(err, "update index entry %s -> %s", eco, pkg)
			}
		}
	}

	for eco := range st.ecosystems {
		if err := pruneEcosystem(tx, eco); err != nil {
			return errors.Wrapf(err, "prune %q", eco)
		}
	}

	if parent := tx.Bucket([]byte("attack")); parent != nil {
		for kind := range st.attackKinds {
			if b := parent.Bucket([]byte(string(kind))); b != nil && isEmptyBucket(b) {
				if err := parent.DeleteBucket([]byte(string(kind))); err != nil {
					return errors.Wrapf(err, "delete %q", fmt.Sprintf("attack -> %s", kind))
				}
			}
		}
	}

	return nil
}

// updateIndexEntry removes the root IDs of del from <ecosystem>:index:<pkg>,
// then adds the ones of add, and deletes the entry once it lists no root.
func updateIndexEntry(tx *bolt.Tx, st *updateBatch, eco ecosystemTypes.Ecosystem, pkg string, add, del map[dataTypes.RootID]struct{}) error {
	eb := tx.Bucket([]byte(eco))
	if eb == nil {
		if len(add) == 0 {
			return nil
		}
		return errors.Errorf("%q is not exists", eco)
	}
	eib := eb.Bucket([]byte("index"))
	if eib == nil {
		if len(add) == 0 {
			return nil
		}
		return errors.Errorf("%q is not exists", fmt.Sprintf("%s -> index", eco))
	}

	var existing []dataTypes.RootID
	if bs := eib.Get([]byte(pkg)); len(bs) > 0 {
		if err := util.Unmarshal(bs, &existing); err != nil {
			return errors.Wrapf(err, "unmarshal %q", fmt.Sprintf("%s -> index -> %s", eco, pkg))
		}
	}

	rootIDs := slices.DeleteFunc(slices.Clone(existing), func(id dataTypes.RootID) bool {
		_, ok := del[id]
		return ok
	})
	rootIDs = slices.AppendSeq(rootIDs, maps.Keys(add))
	slices.Sort(rootIDs)
	rootIDs = slices.Compact(rootIDs)

	if slices.Equal(rootIDs, existing) {
		return nil
	}
	if len(rootIDs) == 0 {
		if err := st.delete(eib, pkg, string(eco), "index"); err != nil {
			return errors.Wrapf(err, "delete %q", fmt.Sprintf("%s -> index -> %s", eco, pkg))
		}
		return nil
	}

	bs, err := util.Marshal(rootIDs)
	if err != nil {
		return errors.Wrap(err, "marshal root IDs")
	}
	if err := st.put(eib, pkg, bs, string(eco), "index"); err != nil {
		return errors.Wrapf(err, "put %q", fmt.Sprintf("%s -> index -> %s", eco, pkg))
	}
	return nil
}

func isEmptyBucket(b *bolt.Bucket) bool {
	k, _ := b.Cursor().First()
	return k == nil
}

// pruneEcosystem deletes what a removal left empty in the bucket of eco: its
// detection and index buckets once no root has a detection in it, its kb
// bucket once it holds no kb, and the bucket itself once it has neither.
// putDetection creates detection and index together, and putMicrosoftKB
// creates kb, so a database built from scratch has none of them empty.
func pruneEcosystem(tx *bolt.Tx, eco ecosystemTypes.Ecosystem) error {
	eb := tx.Bucket([]byte(eco))
	if eb == nil {
		return nil
	}

	if edb := eb.Bucket([]byte("detection")); edb != nil && isEmptyBucket(edb) {
		if eib := eb.Bucket([]byte("index")); eib != nil {
			// An index entry names roots to read the detection of: one left
			// without any detection would fail every detection that reaches it.
			if !isEmptyBucket(eib) {
				return errors.Errorf("%q is not empty while %q is", fmt.Sprintf("%s -> index", eco), fmt.Sprintf("%s -> detection", eco))
			}
			if err := eb.DeleteBucket([]byte("index")); err != nil {
				return errors.Wrapf(err, "delete %q", fmt.Sprintf("%s -> index", eco))
			}
		}
		if err := eb.DeleteBucket([]byte("detection")); err != nil {
			return errors.Wrapf(err, "delete %q", fmt.Sprintf("%s -> detection", eco))
		}
	}

	if ekb := eb.Bucket([]byte("kb")); ekb != nil && isEmptyBucket(ekb) {
		if err := eb.DeleteBucket([]byte("kb")); err != nil {
			return errors.Wrapf(err, "delete %q", fmt.Sprintf("%s -> kb", eco))
		}
	}

	if isEmptyBucket(eb) {
		if err := tx.DeleteBucket([]byte(eco)); err != nil {
			return errors.Wrapf(err, "delete %q", eco)
		}
	}

	return nil
}

// removeUpdatedFile removes what the old file at p put under a key the new
// file does not put under: every entry of a file that is gone, and the
// entries of a file whose root, kb or catalog ID, or data source, changed.
// It reports whether the new tree has a file at p that differs from the old
// one, which putUpdatedFile is then to put.
func removeUpdatedFile(tx *bolt.Tx, st *updateBatch, u dbTypes.SourceUpdate, p string) (bool, error) {
	o, err := readUpdatedFile(u.Old, p)
	if err != nil {
		return false, errors.Wrap(err, "read old")
	}
	n, err := readUpdatedFile(u.New, p)
	if err != nil {
		return false, errors.Wrap(err, "read new")
	}
	if o == nil {
		return n != nil, nil
	}
	if n != nil && bytes.Equal(o, n) {
		return false, nil
	}

	switch dir := updatedDir(p); dir {
	case "data":
		var od dataTypes.Data
		if err := json.Unmarshal(o, &od); err != nil {
			return false, errors.Wrap(err, "unmarshal old")
		}
		if n != nil {
			var nd dataTypes.Data
			if err := json.Unmarshal(n, &nd); err != nil {
				return false, errors.Wrap(err, "unmarshal new")
			}
			if od.ID == nd.ID && od.DataSource.ID == nd.DataSource.ID {
				return true, nil
			}
		}
		if err := applyData(tx, st, od.DataSource.ID, od.ID, nil); err != nil {
			return false, errors.Wrap(err, "remove data")
		}
	case "microsoftkb":
		var okb microsoftkbTypes.KB
		if err := json.Unmarshal(o, &okb); err != nil {
			return false, errors.Wrap(err, "unmarshal old")
		}
		if n != nil {
			var nkb microsoftkbTypes.KB
			if err := json.Unmarshal(n, &nkb); err != nil {
				return false, errors.Wrap(err, "unmarshal new")
			}
			if okb.KBID == nkb.KBID && okb.DataSource.ID == nkb.DataSource.ID {
				return true, nil
			}
		}
		if eb := tx.Bucket([]byte(ecosystemTypes.EcosystemTypeMicrosoft)); eb != nil {
			if ekb := eb.Bucket([]byte("kb")); ekb != nil {
				if err := deleteSourceEntry[microsoftkbTypes.KB](st, ekb, okb.KBID, okb.DataSource.ID, fmt.Sprintf("%s -> kb -> %s", ecosystemTypes.EcosystemTypeMicrosoft, okb.KBID), ecosystemTypes.EcosystemTypeMicrosoft, "kb"); err != nil {
					return false, errors.Wrap(err, "remove microsoft kb")
				}
				st.ecosystems[ecosystemTypes.EcosystemTypeMicrosoft] = struct{}{}
			}
		}
	case "attack":
		var oa attackTypes.Attack
		if err := json.Unmarshal(o, &oa); err != nil {
			return false, errors.Wrap(err, "unmarshal old")
		}
		if n != nil {
			var na attackTypes.Attack
			if err := json.Unmarshal(n, &na); err != nil {
				return false, errors.Wrap(err, "unmarshal new")
			}
			if oa.Kind == na.Kind && oa.ID == na.ID && oa.DataSource.ID == na.DataSource.ID {
				return true, nil
			}
		}
		if parent := tx.Bucket([]byte("attack")); parent != nil {
			if b := parent.Bucket([]byte(string(oa.Kind))); b != nil {
				if err := deleteSourceEntry[attackTypes.Attack](st, b, oa.ID, oa.DataSource.ID, fmt.Sprintf("attack -> %s -> %s", oa.Kind, oa.ID), "attack", string(oa.Kind)); err != nil {
					return false, errors.Wrap(err, "remove attack")
				}
				st.attackKinds[oa.Kind] = struct{}{}
			}
		}
	case "capec":
		var oc capecTypes.CAPEC
		if err := json.Unmarshal(o, &oc); err != nil {
			return false, errors.Wrap(err, "unmarshal old")
		}
		if n != nil {
			var nc capecTypes.CAPEC
			if err := json.Unmarshal(n, &nc); err != nil {
				return false, errors.Wrap(err, "unmarshal new")
			}
			if oc.ID == nc.ID && oc.DataSource.ID == nc.DataSource.ID {
				return true, nil
			}
		}
		if b := tx.Bucket([]byte("capec")); b != nil {
			if err := deleteSourceEntry[capecTypes.CAPEC](st, b, oc.ID, oc.DataSource.ID, fmt.Sprintf("capec -> %s", oc.ID), "capec"); err != nil {
				return false, errors.Wrap(err, "remove capec")
			}
		}
	case "cwe":
		var ow cweTypes.CWE
		if err := json.Unmarshal(o, &ow); err != nil {
			return false, errors.Wrap(err, "unmarshal old")
		}
		if n != nil {
			var nw cweTypes.CWE
			if err := json.Unmarshal(n, &nw); err != nil {
				return false, errors.Wrap(err, "unmarshal new")
			}
			if ow.ID == nw.ID && ow.DataSource.ID == nw.DataSource.ID {
				return true, nil
			}
		}
		if b := tx.Bucket([]byte("cwe")); b != nil {
			if err := deleteSourceEntry[cweTypes.CWE](st, b, ow.ID, ow.DataSource.ID, fmt.Sprintf("cwe -> %s", ow.ID), "cwe"); err != nil {
				return false, errors.Wrap(err, "remove cwe")
			}
		}
	default:
		return false, errors.Errorf("unexpected directory. expected: %q, actual: %q", updateDirs, dir)
	}

	return n != nil, nil
}

// putUpdatedFile puts the new file at p: a data file replaces what its data
// source gave its root, the others replace their data source's entry.
func putUpdatedFile(tx *bolt.Tx, st *updateBatch, u dbTypes.SourceUpdate, p string) error {
	n, err := fs.ReadFile(u.New, p)
	if err != nil {
		return errors.Wrapf(err, "read %s", p)
	}

	switch dir := updatedDir(p); dir {
	case "data":
		var data dataTypes.Data
		if err := json.Unmarshal(n, &data); err != nil {
			return errors.Wrapf(err, "unmarshal %s", p)
		}
		if err := applyData(tx, st, data.DataSource.ID, data.ID, &data); err != nil {
			return errors.Wrap(err, "put data")
		}
	case "microsoftkb":
		var kb microsoftkbTypes.KB
		if err := json.Unmarshal(n, &kb); err != nil {
			return errors.Wrapf(err, "unmarshal %s", p)
		}
		if err := putMicrosoftKB(tx, kb); err != nil {
			return errors.Wrap(err, "put microsoft kb")
		}
		st.touch(kb.KBID, ecosystemTypes.EcosystemTypeMicrosoft, "kb")
	case "attack":
		var a attackTypes.Attack
		if err := json.Unmarshal(n, &a); err != nil {
			return errors.Wrapf(err, "unmarshal %s", p)
		}
		if a.ID == "" || a.Kind == "" {
			return errors.Errorf("attack record at %s has empty id or kind", p)
		}
		if err := putAttack(tx, a); err != nil {
			return errors.Wrap(err, "put attack")
		}
		st.touch(a.ID, "attack", string(a.Kind))
	case "capec":
		var c capecTypes.CAPEC
		if err := json.Unmarshal(n, &c); err != nil {
			return errors.Wrapf(err, "unmarshal %s", p)
		}
		if c.ID == "" {
			return errors.Errorf("capec record at %s has empty id", p)
		}
		if err := putCAPEC(tx, c); err != nil {
			return errors.Wrap(err, "put capec")
		}
		st.touch(c.ID, "capec")
	case "cwe":
		var w cweTypes.CWE
		if err := json.Unmarshal(n, &w); err != nil {
			return errors.Wrapf(err, "unmarshal %s", p)
		}
		if w.ID == "" {
			return errors.Errorf("cwe record at %s has empty id", p)
		}
		if err := putCWE(tx, w); err != nil {
			return errors.Wrap(err, "put cwe")
		}
		st.touch(w.ID, "cwe")
	default:
		return errors.Errorf("unexpected directory. expected: %q, actual: %q", updateDirs, dir)
	}

	return nil
}

// deleteSourceEntry deletes the entry of source from the map[<Source ID>]T
// stored at key of b, and the key itself once no data source is left in it.
func deleteSourceEntry[T any](st *updateBatch, b *bolt.Bucket, key string, source sourceTypes.SourceID, label string, path ...string) error {
	bs := b.Get([]byte(key))
	if len(bs) == 0 {
		return nil
	}

	m := make(map[sourceTypes.SourceID]T)
	if err := util.Unmarshal(bs, &m); err != nil {
		return errors.Wrapf(err, "unmarshal %q", label)
	}
	if _, ok := m[source]; !ok {
		return nil
	}
	delete(m, source)

	if len(m) == 0 {
		if err := st.delete(b, key, path...); err != nil {
			return errors.Wrapf(err, "delete %q", label)
		}
		return nil
	}

	bs, err := util.Marshal(m)
	if err != nil {
		return errors.Wrapf(err, "marshal %q", label)
	}
	if err := st.put(b, key, bs, path...); err != nil {
		return errors.Wrapf(err, "put %q", label)
	}
	return nil
}

// applyData makes the root id hold, for source, what data holds and nothing
// else; a nil data removes source from the root. What source held before is
// read from the database: the root lists the advisories, vulnerabilities and
// ecosystems any data source gives it, and each of their values says which
// data sources do.
func applyData(tx *bolt.Tx, st *updateBatch, source sourceTypes.SourceID, id dataTypes.RootID, data *dataTypes.Data) error {
	vb := tx.Bucket([]byte("vulnerability"))
	if vb == nil {
		return errors.Errorf("%q is not exists", "vulnerability")
	}
	vrb := vb.Bucket([]byte("root"))
	if vrb == nil {
		return errors.Errorf("%q is not exists", "vulnerability -> root")
	}
	vab := vb.Bucket([]byte("advisory"))
	if vab == nil {
		return errors.Errorf("%q is not exists", "vulnerability -> advisory")
	}
	vvb := vb.Bucket([]byte("vulnerability"))
	if vvb == nil {
		return errors.Errorf("%q is not exists", "vulnerability -> vulnerability")
	}

	var (
		stored vulnerabilityRoot
		found  bool
		before []byte
	)
	if bs := vrb.Get([]byte(id)); len(bs) > 0 {
		if err := util.Unmarshal(bs, &stored); err != nil {
			return errors.Wrapf(err, "unmarshal %q", fmt.Sprintf("vulnerability -> root -> %s", id))
		}
		found = true
		before = bytes.Clone(bs)
	}

	var (
		advisories      []advisoryTypes.Advisory
		vulnerabilities []vulnerabilityTypes.Vulnerability
	)
	if data != nil {
		advisories, vulnerabilities = data.Advisories, data.Vulnerabilities
	}

	ecosystems, err := applyDetections(tx, st, source, id, stored.Ecosystems, data)
	if err != nil {
		return errors.Wrap(err, "apply detections")
	}
	as, err := applyContents(st, vab, "advisory", source, id, stored.Advisories, advisories, func(a advisoryTypes.Advisory) advisoryContentTypes.AdvisoryID { return a.Content.ID })
	if err != nil {
		return errors.Wrap(err, "apply advisories")
	}
	vs, err := applyContents(st, vvb, "vulnerability", source, id, stored.Vulnerabilities, vulnerabilities, func(v vulnerabilityTypes.Vulnerability) vulnerabilityContentTypes.VulnerabilityID {
		return v.Content.ID
	})
	if err != nil {
		return errors.Wrap(err, "apply vulnerabilities")
	}

	// The data sources of the root, from the last added to the first.
	contributors := slices.DeleteFunc(slices.Clone(stored.DataSources), func(s sourceTypes.SourceID) bool { return s == source })
	if data != nil {
		if slices.Contains(stored.DataSources, source) {
			contributors = slices.Clone(stored.DataSources)
		} else {
			contributors = slices.Insert(contributors, st.position(contributors, source), source)
		}
	}
	if len(contributors) == 0 {
		if found {
			if err := st.delete(vrb, string(id), "vulnerability", "root"); err != nil {
				return errors.Wrapf(err, "delete %q", fmt.Sprintf("vulnerability -> root -> %s", id))
			}
		}
		return nil
	}

	// The root is what putRoot leaves after the files of its data sources are
	// put from the first added to the last: each puts its own IDs first, then
	// the ones already there that it does not name.
	root := vulnerabilityRoot{ID: id}
	for _, s := range slices.Backward(contributors) {
		if s == source {
			root.Advisories = mergeFront(func() []advisoryContentTypes.AdvisoryID {
				ids := make([]advisoryContentTypes.AdvisoryID, 0, len(data.Advisories))
				for _, a := range data.Advisories {
					ids = append(ids, a.Content.ID)
				}
				return ids
			}(), root.Advisories)
			root.Vulnerabilities = mergeFront(func() []vulnerabilityContentTypes.VulnerabilityID {
				ids := make([]vulnerabilityContentTypes.VulnerabilityID, 0, len(data.Vulnerabilities))
				for _, v := range data.Vulnerabilities {
					ids = append(ids, v.Content.ID)
				}
				return ids
			}(), root.Vulnerabilities)
			root.Ecosystems = mergeFront(func() []ecosystemTypes.Ecosystem {
				es := make([]ecosystemTypes.Ecosystem, 0, len(data.Detections))
				for _, d := range data.Detections {
					es = append(es, d.Ecosystem)
				}
				return es
			}(), root.Ecosystems)
		} else {
			// In ascending order, as vuls-data-update sorts them in the
			// file of s.
			root.Advisories = mergeFront(as[s], root.Advisories)
			root.Vulnerabilities = mergeFront(vs[s], root.Vulnerabilities)
			root.Ecosystems = mergeFront(ecosystems[s], root.Ecosystems)
		}
		root.DataSources = mergeFront([]sourceTypes.SourceID{s}, root.DataSources)
	}

	bs, err := util.Marshal(root)
	if err != nil {
		return errors.Wrap(err, "marshal root")
	}
	if bytes.Equal(bs, before) {
		return nil
	}
	if err := st.put(vrb, string(id), bs, "vulnerability", "root"); err != nil {
		return errors.Wrapf(err, "put %q", fmt.Sprintf("vulnerability -> root -> %s", id))
	}

	return nil
}

// position returns where source goes in contributors, the data sources of a
// root from the last added to the first: after the ones added after it. A
// source the order does not name goes first.
func (st *updateBatch) position(contributors []sourceTypes.SourceID, source sourceTypes.SourceID) int {
	rs, ok := st.rank[source]
	if !ok {
		return 0
	}
	pos := 0
	for i, s := range contributors {
		if r, ok := st.rank[s]; ok && r > rs {
			pos = i + 1
		}
	}
	return pos
}

// mergeFront returns front followed by the elements of rest it does not hold,
// as putRoot merges the IDs of a file with the ones the root already lists.
func mergeFront[T comparable](front, rest []T) []T {
	merged := slices.Clone(front)
	for _, e := range rest {
		if !slices.Contains(merged, e) {
			merged = append(merged, e)
		}
	}
	return merged
}

// walkConditions returns the index keys of conditions, sorted and without
// duplicates.
func walkConditions(conditions []conditionTypes.Condition) ([]string, error) {
	var pkgs []string
	for _, cond := range conditions {
		ps, err := util.WalkCriteria(cond.Criteria)
		if err != nil {
			return nil, errors.Wrap(err, "walk criteria")
		}
		pkgs = append(pkgs, ps...)
	}
	slices.Sort(pkgs)
	return slices.Compact(pkgs), nil
}

// applyDetections replaces the conditions of source in the detection of the
// root id for every ecosystem data has a detection in, and removes them from
// the ecosystems of candidates it has none in. The index changes that follow
// are left in st: the root is added under the keys of its new conditions and
// removed from the keys of the old ones that no condition left for the root
// in that ecosystem has. It returns the ecosystems the other data sources
// have a detection of the root in, in ascending order.
func applyDetections(tx *bolt.Tx, st *updateBatch, source sourceTypes.SourceID, id dataTypes.RootID, candidates []ecosystemTypes.Ecosystem, data *dataTypes.Data) (map[sourceTypes.SourceID][]ecosystemTypes.Ecosystem, error) {
	conditions := make(map[ecosystemTypes.Ecosystem][]conditionTypes.Condition)
	// As putDetection indexes them: the keys of every detection of the file,
	// those of one a later detection of the same ecosystem overwrites included.
	keys := make(map[ecosystemTypes.Ecosystem][]string)
	ecosystems := slices.Clone(candidates)
	if data != nil {
		for _, d := range data.Detections {
			conditions[d.Ecosystem] = d.Conditions
			ps, err := walkConditions(d.Conditions)
			if err != nil {
				return nil, errors.Wrapf(err, "walk %q conditions", d.Ecosystem)
			}
			keys[d.Ecosystem] = append(keys[d.Ecosystem], ps...)
			if !slices.Contains(ecosystems, d.Ecosystem) {
				ecosystems = append(ecosystems, d.Ecosystem)
			}
		}
	}

	slices.Sort(ecosystems)

	others := make(map[sourceTypes.SourceID][]ecosystemTypes.Ecosystem)
	for _, eco := range ecosystems {
		conds, put := conditions[eco]

		var edb *bolt.Bucket
		if put {
			eb, err := tx.CreateBucketIfNotExists([]byte(eco))
			if err != nil {
				return nil, errors.Wrapf(err, "create %q if not exists", eco)
			}
			edb, err = eb.CreateBucketIfNotExists([]byte("detection"))
			if err != nil {
				return nil, errors.Wrapf(err, "create %q if not exists", fmt.Sprintf("%s -> detection", eco))
			}
			if _, err := eb.CreateBucketIfNotExists([]byte("index")); err != nil {
				return nil, errors.Wrapf(err, "create %q if not exists", fmt.Sprintf("%s -> index", eco))
			}
		} else {
			eb := tx.Bucket([]byte(eco))
			if eb == nil {
				continue
			}
			edb = eb.Bucket([]byte("detection"))
			if edb == nil {
				continue
			}
		}

		m := make(map[sourceTypes.SourceID][]conditionTypes.Condition)
		if bs := edb.Get([]byte(id)); len(bs) > 0 {
			if err := util.Unmarshal(bs, &m); err != nil {
				return nil, errors.Wrapf(err, "unmarshal %q", fmt.Sprintf("%s -> detection -> %s", eco, id))
			}
		}

		prev, had := m[source]
		if put || had {
			var removed []string
			if had {
				ps, err := walkConditions(prev)
				if err != nil {
					return nil, errors.Wrapf(err, "walk %q", fmt.Sprintf("%s -> detection -> %s", eco, id))
				}
				removed = slices.DeleteFunc(ps, func(p string) bool { return slices.Contains(keys[eco], p) })
			}

			if put {
				m[source] = conds
			} else {
				delete(m, source)
			}

			if len(m) == 0 {
				if err := st.delete(edb, string(id), string(eco), "detection"); err != nil {
					return nil, errors.Wrapf(err, "delete %q", fmt.Sprintf("%s -> detection -> %s", eco, id))
				}
			} else {
				bs, err := util.Marshal(m)
				if err != nil {
					return nil, errors.Wrap(err, "marshal conditions map")
				}
				if err := st.put(edb, string(id), bs, string(eco), "detection"); err != nil {
					return nil, errors.Wrapf(err, "put %q", fmt.Sprintf("%s -> detection -> %s", eco, id))
				}
			}

			for _, p := range keys[eco] {
				st.indexAdd.add(eco, p, id)
			}
			if len(removed) > 0 {
				var kept []string
				for s, cs := range m {
					if s == source {
						continue
					}
					ps, err := walkConditions(cs)
					if err != nil {
						return nil, errors.Wrapf(err, "walk %q", fmt.Sprintf("%s -> detection -> %s", eco, id))
					}
					kept = append(kept, ps...)
				}
				for _, p := range removed {
					if !slices.Contains(kept, p) {
						st.indexDel.add(eco, p, id)
					}
				}
			}
			st.ecosystems[eco] = struct{}{}
		}

		for s := range m {
			if s != source {
				others[s] = append(others[s], eco)
			}
		}
	}

	return others, nil
}

// applyContents replaces, in the advisory or vulnerability bucket b, what
// source gives the root id: under each ID of contents, the contents of that
// ID in the order of the file, and nothing under the IDs of candidates that
// contents does not have. It returns the IDs the other data sources give the
// root, in ascending order, each as many times as that data source has
// contents of it.
func applyContents[ID ~string, T any](st *updateBatch, b *bolt.Bucket, kind string, source sourceTypes.SourceID, id dataTypes.RootID, candidates []ID, contents []T, idOf func(T) ID) (map[sourceTypes.SourceID][]ID, error) {
	byID := make(map[ID][]T)
	ids := slices.Clone(candidates)
	for _, c := range contents {
		cid := idOf(c)
		byID[cid] = append(byID[cid], c)
		if !slices.Contains(ids, cid) {
			ids = append(ids, cid)
		}
	}
	slices.Sort(ids)

	others := make(map[sourceTypes.SourceID][]ID)
	for _, cid := range slices.Compact(ids) {
		m := make(map[sourceTypes.SourceID]map[dataTypes.RootID][]T)
		if bs := b.Get([]byte(cid)); len(bs) > 0 {
			if err := util.Unmarshal(bs, &m); err != nil {
				return nil, errors.Wrapf(err, "unmarshal %q", fmt.Sprintf("vulnerability -> %s -> %s", kind, cid))
			}
		}

		cs, put := byID[cid]
		_, had := m[source][id]
		if put || had {
			if put {
				if m[source] == nil {
					m[source] = make(map[dataTypes.RootID][]T)
				}
				m[source][id] = cs
			} else {
				delete(m[source], id)
				if len(m[source]) == 0 {
					delete(m, source)
				}
			}

			if len(m) == 0 {
				if err := st.delete(b, string(cid), "vulnerability", kind); err != nil {
					return nil, errors.Wrapf(err, "delete %q", fmt.Sprintf("vulnerability -> %s -> %s", kind, cid))
				}
			} else {
				bs, err := util.Marshal(m)
				if err != nil {
					return nil, errors.Wrapf(err, "marshal %s map", kind)
				}
				if err := st.put(b, string(cid), bs, "vulnerability", kind); err != nil {
					return nil, errors.Wrapf(err, "put %q", fmt.Sprintf("vulnerability -> %s -> %s", kind, cid))
				}
			}
		}

		for s, byRoot := range m {
			if s == source {
				continue
			}
			for range byRoot[id] {
				others[s] = append(others[s], cid)
			}
		}
	}

	return others, nil
}

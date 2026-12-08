package boltdb

import (
	"bytes"
	"cmp"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/MaineK00n/vuls2/pkg/db/session/internal/util"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
)

// An overlay is a second, small database that holds what changed in a
// database since a copy of it, the base, was distributed. It has the buckets
// of the database and, under each key put or deleted since the base, the value
// the database now holds or a tombstone. A Connection opened with
// Config.OverlayPath reads the two as one database: the overlay answers for
// the keys it holds, the base for the others. A reader that has the base is
// then up to date once it has the overlay, which Update keeps as it writes.
//
// boltdb (overlay): metadata:db -> dbTypes.Metadata of the database as of the overlay
// boltdb (overlay): metadata:overlay -> overlayHeader
// boltdb (overlay): metadata:update -> updateMarker of the database as of the overlay, if any
// boltdb (overlay): <bucket>:...:<key> -> the value the database holds, or tombstone
//
// The metadata bucket is not read through the overlay: GetMetadata answers
// for the file at Config.Path.

// tombstone is the value the overlay holds for a key the database no longer
// has. No value of the database starts with it: they are JSON documents.
var tombstone = []byte{0x00}

// pathSeparator joins the names of the buckets from the root to a bucket.
const pathSeparator = "\x00"

type overlayHeader struct {
	// Base identifies the database the overlay holds the changes since.
	Base overlayBase `json:"base"`
	// Previous is the LastModified the database had when the metadata the
	// overlay holds was written: the one of a database whose last update
	// failed after the overlay took it.
	Previous time.Time `json:"previous,omitzero"`
	// Buckets lists the buckets of the database as of the overlay, a parent
	// before its children, down to the second level: the buckets below hold
	// keys only. A bucket the base has and this does not list is gone.
	Buckets [][]string `json:"buckets"`
}

type overlayBase struct {
	SchemaVersion uint      `json:"schema_version"`
	LastModified  time.Time `json:"last_modified,omitzero"`
}

// overlayKey names a key of the database to copy into the overlay.
type overlayKey struct {
	path string
	key  string
}

// layer is what a Connection keeps of its overlay between transactions.
type layer struct {
	base overlayBase
	// modified is the LastModified of the database as of the overlay, and
	// previous the one it had before, as the header gives it.
	modified time.Time
	previous time.Time
	// buckets has the path of every bucket the header lists, and top the
	// top-level ones in the order a database lists them.
	buckets map[string]struct{}
	top     []string
}

func newLayer(header overlayHeader, modified time.Time) *layer {
	l := &layer{base: header.Base, modified: modified, previous: header.Previous, buckets: make(map[string]struct{}, len(header.Buckets))}
	for _, p := range header.Buckets {
		l.buckets[strings.Join(p, pathSeparator)] = struct{}{}
		if len(p) == 1 {
			l.top = append(l.top, p[0])
		}
	}
	slices.Sort(l.top)
	return l
}

// openOverlay opens the overlay at Config.OverlayPath and checks that it is
// one of the database. A connection that can write keeps an overlay that is
// not, for InitOverlay to start over: everything else then fails on it.
func (c *Connection) openOverlay() error {
	readOnly := c.Config.Options != nil && c.Config.Options.ReadOnly

	// Opening the file the database is open on would wait for its own lock.
	di, err := os.Stat(c.Config.Path)
	if err != nil {
		return errors.Wrapf(err, "stat %s", c.Config.Path)
	}
	switch oi, err := os.Stat(c.Config.OverlayPath); {
	case err == nil:
		if os.SameFile(di, oi) {
			return errors.Errorf("%s is the database, not an overlay of it", c.Config.OverlayPath)
		}
	case !errors.Is(err, os.ErrNotExist):
		return errors.Wrapf(err, "stat %s", c.Config.OverlayPath)
	}

	db, err := bolt.Open(c.Config.OverlayPath, func() os.FileMode {
		if readOnly {
			return 0400
		}
		return 0600
	}(), c.Config.Options)
	if err != nil {
		return errors.Wrapf(err, "open %s", c.Config.OverlayPath)
	}
	c.overlay = db

	c.layer, c.overlayErr = c.loadOverlay()
	if c.overlayErr != nil && readOnly {
		_ = c.overlay.Close() //nolint:errcheck
		c.overlay = nil
		return c.overlayErr
	}
	return nil
}

func (c *Connection) loadOverlay() (*layer, error) {
	var (
		header   overlayHeader
		modified time.Time
		found    bool
	)
	if err := c.overlay.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket([]byte("metadata"))
		if mb == nil {
			return nil
		}
		bs := mb.Get([]byte("overlay"))
		if len(bs) == 0 {
			return nil
		}
		if err := util.Unmarshal(bs, &header); err != nil {
			return errors.Wrapf(err, "unmarshal %q", "metadata -> overlay")
		}

		var m dbTypes.Metadata
		if err := util.Unmarshal(mb.Get([]byte("db")), &m); err != nil {
			return errors.Wrapf(err, "unmarshal %q", "metadata -> db")
		}
		modified = m.LastModified
		found = true
		return nil
	}); err != nil {
		return nil, errors.Wrapf(err, "read overlay %s", c.Config.OverlayPath)
	}
	if !found {
		return nil, errors.Errorf("%s is not an overlay, or is not initialized", c.Config.OverlayPath)
	}

	meta, err := c.GetMetadata()
	if err != nil {
		return nil, errors.Wrap(err, "get metadata")
	}
	if header.Base.SchemaVersion != SchemaVersion || meta.SchemaVersion != SchemaVersion {
		return nil, errors.Errorf("unexpected schema version. expected: %d, actual: %d (db), %d (overlay)", SchemaVersion, meta.SchemaVersion, header.Base.SchemaVersion)
	}
	// The base as distributed, the database the overlay was written beside,
	// which holds what the overlay holds already, or that database as its
	// last update left it when it failed after the overlay took it.
	if !meta.LastModified.Equal(header.Base.LastModified) && !meta.LastModified.Equal(modified) && (header.Previous.IsZero() || !meta.LastModified.Equal(header.Previous)) {
		return nil, errors.Errorf("overlay %s is not one of %s. overlay base last modified: %s, overlay last modified: %s, db last modified: %s",
			c.Config.OverlayPath, c.Config.Path, header.Base.LastModified.Format(time.RFC3339Nano), modified.Format(time.RFC3339Nano), meta.LastModified.Format(time.RFC3339Nano))
	}

	return newLayer(header, modified), nil
}

// InitOverlay empties the overlay and makes the database, as it is now, its
// base: a copy of the database made at this point is what the overlay is to
// be read over.
func (c *Connection) InitOverlay() error {
	if c.overlay == nil {
		return errors.New("overlay is not set")
	}

	var (
		meta    dbTypes.Metadata
		buckets [][]string
	)
	if err := c.conn.View(func(tx *bolt.Tx) error {
		var err error
		meta, err = readMetadata(tx)
		if err != nil {
			return errors.Wrap(err, "read metadata")
		}

		// A base is a database every update of finished: the overlay only
		// has what is written from now on.
		if err := checkNoUpdateMarker(tx); err != nil {
			return err
		}

		buckets, err = listBuckets(tx)
		if err != nil {
			return errors.Wrap(err, "list buckets")
		}
		return nil
	}); err != nil {
		return errors.WithStack(err)
	}
	if meta.SchemaVersion != SchemaVersion {
		return errors.Errorf("unexpected schema version. expected: %d, actual: %d", SchemaVersion, meta.SchemaVersion)
	}

	// Emptying a file given by mistake, a database for instance, loses it:
	// only a file with nothing in it, or an overlay, is started over.
	if err := c.overlay.View(func(tx *bolt.Tx) error {
		if mb := tx.Bucket([]byte("metadata")); mb != nil && mb.Get([]byte("overlay")) != nil {
			return nil
		}
		return tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			return errors.Errorf("%s is not an overlay and is not empty: it has %q", c.Config.OverlayPath, name)
		})
	}); err != nil {
		return errors.WithStack(err)
	}
	// What a fetch recorded about the file, not about its content.
	meta.Digest, meta.Downloaded = nil, nil

	header := overlayHeader{Base: overlayBase{SchemaVersion: meta.SchemaVersion, LastModified: meta.LastModified}, Buckets: buckets}
	if err := c.overlay.Update(func(tx *bolt.Tx) error {
		var names [][]byte
		if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			names = append(names, bytes.Clone(name))
			return nil
		}); err != nil {
			return errors.Wrap(err, "foreach root")
		}
		for _, n := range names {
			if err := tx.DeleteBucket(n); err != nil {
				return errors.Wrapf(err, "delete %q", n)
			}
		}

		if _, err := tx.CreateBucket([]byte("metadata")); err != nil {
			return errors.Wrapf(err, "create %q", "metadata")
		}
		if err := putMetadata(tx, meta); err != nil {
			return errors.Wrap(err, "put metadata")
		}
		if err := putOverlayHeader(tx, header); err != nil {
			return errors.Wrap(err, "put overlay header")
		}
		return nil
	}); err != nil {
		return errors.Wrapf(err, "initialize overlay %s", c.Config.OverlayPath)
	}

	c.layer, c.overlayErr = newLayer(header, meta.LastModified), nil
	return nil
}

// ApplyOverlay writes into the database what the overlay holds, in one
// transaction: the database alone is then what it and the overlay read as,
// and Update can write to both. Applying an overlay again changes nothing.
func (c *Connection) ApplyOverlay() error {
	if c.overlay == nil {
		return errors.New("overlay is not set")
	}
	if c.overlayErr != nil {
		return c.overlayErr
	}

	// The overlay transaction is the outer one: the values put into the
	// database point into it until the database transaction commits.
	if err := c.overlay.View(func(otx *bolt.Tx) error {
		return c.conn.Update(func(tx *bolt.Tx) error {
			if err := otx.ForEach(func(name []byte, ob *bolt.Bucket) error {
				if string(name) == "metadata" {
					return nil
				}
				return applyOverlayBucket(tx, ob, []string{string(name)})
			}); err != nil {
				return errors.Wrap(err, "apply keys")
			}

			have, err := listBuckets(tx)
			if err != nil {
				return errors.Wrap(err, "list buckets")
			}
			// Children first, so that a parent is empty by the time it goes.
			for _, p := range slices.Backward(have) {
				if _, ok := c.layer.buckets[strings.Join(p, pathSeparator)]; ok {
					continue
				}
				b := bucketAt(tx, p)
				if b == nil {
					continue
				}
				if !isEmptyBucket(b) {
					return errors.Errorf("%q is not empty while the overlay does not list it", strings.Join(p, " -> "))
				}
				if err := deleteBucketAt(tx, p); err != nil {
					return errors.Wrapf(err, "delete %q", strings.Join(p, " -> "))
				}
			}
			for p := range c.layer.buckets {
				if _, err := createBucketAt(tx, strings.Split(p, pathSeparator)); err != nil {
					return errors.Wrapf(err, "create %q if not exists", strings.ReplaceAll(p, pathSeparator, " -> "))
				}
			}

			var meta dbTypes.Metadata
			if err := util.Unmarshal(otx.Bucket([]byte("metadata")).Get([]byte("db")), &meta); err != nil {
				return errors.Wrapf(err, "unmarshal %q", "metadata -> db")
			}
			meta.Digest, meta.Downloaded = nil, nil
			if err := putMetadata(tx, meta); err != nil {
				return errors.Wrap(err, "put metadata")
			}
			if err := copyUpdateMarker(otx, tx); err != nil {
				return errors.Wrap(err, "copy update marker")
			}
			return nil
		})
	}); err != nil {
		return errors.Wrapf(err, "apply overlay %s", c.Config.OverlayPath)
	}
	return nil
}

func applyOverlayBucket(tx *bolt.Tx, ob *bolt.Bucket, path []string) error {
	return ob.ForEach(func(k, v []byte) error {
		if v == nil {
			return applyOverlayBucket(tx, ob.Bucket(k), append(slices.Clone(path), string(k)))
		}
		if bytes.Equal(v, tombstone) {
			if b := bucketAt(tx, path); b != nil {
				if err := b.Delete(k); err != nil {
					return errors.Wrapf(err, "delete %q", strings.Join(append(slices.Clone(path), string(k)), " -> "))
				}
			}
			return nil
		}
		b, err := createBucketAt(tx, path)
		if err != nil {
			return errors.Wrapf(err, "create %q if not exists", strings.Join(path, " -> "))
		}
		if err := b.Put(k, v); err != nil {
			return errors.Wrapf(err, "put %q", strings.Join(append(slices.Clone(path), string(k)), " -> "))
		}
		return nil
	})
}

// mirror copies into the overlay what tx, a write transaction of the
// database, holds under the keys of touched: the value, or a tombstone for a
// key that is gone. It writes the buckets tx has into the overlay header and,
// with a metadata, the metadata of the database, previous being the
// LastModified the database had until then. The marker of an update that has
// not finished goes with them, so that a base the overlay is applied to is
// the database the overlay was written beside, unfinished update included.
// The overlay commits before tx does: if tx then fails, the overlay is ahead
// of the database until the update is run again with the same arguments.
func (c *Connection) mirror(tx *bolt.Tx, touched map[overlayKey]struct{}, metadata *dbTypes.Metadata, previous time.Time) error {
	if c.overlay != nil {
		if err := c.writeOverlay(tx, touched, metadata, previous); err != nil {
			return err
		}
	}
	if c.afterMirror != nil {
		return c.afterMirror()
	}
	return nil
}

func (c *Connection) writeOverlay(tx *bolt.Tx, touched map[overlayKey]struct{}, metadata *dbTypes.Metadata, previous time.Time) error {
	buckets, err := listBuckets(tx)
	if err != nil {
		return errors.Wrap(err, "list buckets")
	}
	header := overlayHeader{Base: c.layer.base, Previous: c.layer.previous, Buckets: buckets}
	if metadata != nil {
		header.Previous = previous
	}
	modified := c.layer.modified

	keys := make([]overlayKey, 0, len(touched))
	for k := range touched {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b overlayKey) int {
		return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.key, b.key))
	})

	if err := c.overlay.Update(func(otx *bolt.Tx) error {
		for _, k := range keys {
			path := strings.Split(k.path, pathSeparator)

			v := tombstone
			if b := bucketAt(tx, path); b != nil {
				if bs := b.Get([]byte(k.key)); bs != nil {
					v = bs
				}
			}

			ob, err := createBucketAt(otx, path)
			if err != nil {
				return errors.Wrapf(err, "create %q if not exists", strings.Join(path, " -> "))
			}
			if err := ob.Put([]byte(k.key), v); err != nil {
				return errors.Wrapf(err, "put %q", strings.Join(append(path, k.key), " -> "))
			}
		}

		if err := putOverlayHeader(otx, header); err != nil {
			return errors.Wrap(err, "put overlay header")
		}
		if err := copyUpdateMarker(tx, otx); err != nil {
			return errors.Wrap(err, "copy update marker")
		}
		if metadata != nil {
			if err := putMetadata(otx, *metadata); err != nil {
				return errors.Wrap(err, "put metadata")
			}
			modified = metadata.LastModified
		}
		return nil
	}); err != nil {
		return errors.Wrapf(err, "write overlay %s", c.Config.OverlayPath)
	}

	c.layer = newLayer(header, modified)
	return nil
}

// copyUpdateMarker makes metadata -> update of dst what src has: the marker,
// or none. src must stay open until dst commits.
func copyUpdateMarker(src, dst *bolt.Tx) error {
	var bs []byte
	if mb := src.Bucket([]byte("metadata")); mb != nil {
		bs = mb.Get([]byte("update"))
	}

	mb := dst.Bucket([]byte("metadata"))
	if mb == nil {
		return errors.Errorf("%q is not exists", "metadata")
	}
	if bs == nil {
		if err := mb.Delete([]byte("update")); err != nil {
			return errors.Wrapf(err, "delete %q", "metadata -> update")
		}
		return nil
	}
	if err := mb.Put([]byte("update"), bs); err != nil {
		return errors.Wrapf(err, "put %q", "metadata -> update")
	}
	return nil
}

func putOverlayHeader(tx *bolt.Tx, header overlayHeader) error {
	mb := tx.Bucket([]byte("metadata"))
	if mb == nil {
		return errors.Errorf("%q is not exists", "metadata")
	}
	bs, err := util.Marshal(header)
	if err != nil {
		return errors.Wrap(err, "marshal overlay header")
	}
	if err := mb.Put([]byte("overlay"), bs); err != nil {
		return errors.Wrapf(err, "put %q", "metadata -> overlay")
	}
	return nil
}

// listBuckets lists the buckets of tx down to the second level, a parent
// before its children. The top-level buckets that hold keys are not walked.
func listBuckets(tx *bolt.Tx) ([][]string, error) {
	var paths [][]string
	if err := tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		paths = append(paths, []string{string(name)})
		switch string(name) {
		case "metadata", "capec", "cwe", "datasource":
			return nil
		default:
			return b.ForEachBucket(func(k []byte) error {
				paths = append(paths, []string{string(name), string(k)})
				return nil
			})
		}
	}); err != nil {
		return nil, errors.WithStack(err)
	}
	return paths, nil
}

func bucketAt(tx *bolt.Tx, path []string) *bolt.Bucket {
	b := tx.Bucket([]byte(path[0]))
	for _, name := range path[1:] {
		if b == nil {
			return nil
		}
		b = b.Bucket([]byte(name))
	}
	return b
}

func createBucketAt(tx *bolt.Tx, path []string) (*bolt.Bucket, error) {
	b, err := tx.CreateBucketIfNotExists([]byte(path[0]))
	if err != nil {
		return nil, errors.WithStack(err)
	}
	for _, name := range path[1:] {
		b, err = b.CreateBucketIfNotExists([]byte(name))
		if err != nil {
			return nil, errors.WithStack(err)
		}
	}
	return b, nil
}

func deleteBucketAt(tx *bolt.Tx, path []string) error {
	if len(path) == 1 {
		return tx.DeleteBucket([]byte(path[0]))
	}
	parent := bucketAt(tx, path[:len(path)-1])
	if parent == nil {
		return nil
	}
	return parent.DeleteBucket([]byte(path[len(path)-1]))
}

// view runs fn in a read transaction of the database and, when the
// connection has one, of its overlay.
func (c *Connection) view(fn func(tx *layeredTx) error) error {
	if c.overlay == nil {
		return c.conn.View(func(tx *bolt.Tx) error {
			return fn(&layeredTx{base: tx})
		})
	}
	if c.overlayErr != nil {
		return c.overlayErr
	}
	return c.conn.View(func(btx *bolt.Tx) error {
		return c.overlay.View(func(otx *bolt.Tx) error {
			return fn(&layeredTx{base: btx, overlay: otx, layer: c.layer})
		})
	})
}

// layeredTx reads a database through its overlay, as bolt.Tx reads a
// database. Without an overlay it reads the database alone.
type layeredTx struct {
	base    *bolt.Tx
	overlay *bolt.Tx
	layer   *layer
}

// Bucket returns the top-level bucket name, or nil when the database has
// none: the overlay header says so when there is an overlay.
func (tx *layeredTx) Bucket(name []byte) *layeredBucket {
	if tx.overlay == nil {
		b := tx.base.Bucket(name)
		if b == nil {
			return nil
		}
		return &layeredBucket{base: b}
	}

	if _, ok := tx.layer.buckets[string(name)]; !ok {
		return nil
	}
	return &layeredBucket{tx: tx, path: string(name), base: tx.base.Bucket(name), overlay: tx.overlay.Bucket(name)}
}

// ForEachBucket calls fn with the name of each top-level bucket, in order.
func (tx *layeredTx) ForEachBucket(fn func(name []byte) error) error {
	if tx.overlay == nil {
		return tx.base.ForEach(func(name []byte, _ *bolt.Bucket) error {
			return fn(name)
		})
	}

	for _, name := range tx.layer.top {
		if err := fn([]byte(name)); err != nil {
			return err
		}
	}
	return nil
}

// layeredBucket is a bucket of the database as read through the overlay:
// either of base and overlay is nil when that file does not have the bucket.
type layeredBucket struct {
	// tx is nil without an overlay.
	tx   *layeredTx
	path string

	base    *bolt.Bucket
	overlay *bolt.Bucket
}

func (b *layeredBucket) Bucket(name []byte) *layeredBucket {
	if b.tx == nil {
		sb := b.base.Bucket(name)
		if sb == nil {
			return nil
		}
		return &layeredBucket{base: sb}
	}

	path := b.path + pathSeparator + string(name)
	if _, ok := b.tx.layer.buckets[path]; !ok {
		return nil
	}
	sb := &layeredBucket{tx: b.tx, path: path}
	if b.base != nil {
		sb.base = b.base.Bucket(name)
	}
	if b.overlay != nil {
		sb.overlay = b.overlay.Bucket(name)
	}
	return sb
}

// Get returns the value of key, or nil: the one of the overlay when it holds
// the key, and no value when it holds a tombstone.
func (b *layeredBucket) Get(key []byte) []byte {
	if b.overlay != nil {
		if v := b.overlay.Get(key); v != nil {
			if bytes.Equal(v, tombstone) {
				return nil
			}
			return v
		}
	}
	if b.base == nil {
		return nil
	}
	return b.base.Get(key)
}

// ForEach calls fn with each key of the bucket and its value, in key order.
func (b *layeredBucket) ForEach(fn func(k, v []byte) error) error {
	var baseK, baseV, overK, overV []byte
	var bc, oc *bolt.Cursor
	if b.base != nil {
		bc = b.base.Cursor()
		baseK, baseV = bc.First()
	}
	if b.overlay != nil {
		oc = b.overlay.Cursor()
		overK, overV = oc.First()
	}

	for baseK != nil || overK != nil {
		switch c := func() int {
			switch {
			case overK == nil:
				return -1
			case baseK == nil:
				return 1
			default:
				return bytes.Compare(baseK, overK)
			}
		}(); {
		case c < 0:
			if err := fn(baseK, baseV); err != nil {
				return err
			}
			baseK, baseV = bc.Next()
		default:
			if !bytes.Equal(overV, tombstone) {
				if err := fn(overK, overV); err != nil {
					return err
				}
			}
			if c == 0 {
				baseK, baseV = bc.Next()
			}
			overK, overV = oc.Next()
		}
	}
	return nil
}

package update

import (
	"log/slog"
	"os"
	"path/filepath"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"

	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

type options struct {
	dbtype      string
	dbpath      string
	overlay     string
	storageopts session.StorageOptions

	paths []string
	order []sourceTypes.SourceID

	debug bool
}

type Option interface {
	apply(*options)
}

type dbtypeOption string

func (o dbtypeOption) apply(opts *options) {
	opts.dbtype = string(o)
}

func WithDBType(dbtype string) Option {
	return dbtypeOption(dbtype)
}

type dbpathOption string

func (o dbpathOption) apply(opts *options) {
	opts.dbpath = string(o)
}

func WithDBPath(dbpath string) Option {
	return dbpathOption(dbpath)
}

type overlayOption string

func (o overlayOption) apply(opts *options) {
	opts.overlay = string(o)
}

// WithOverlay names the overlay of the db, which gets every key the update
// puts or deletes: the db must hold what the overlay holds already.
func WithOverlay(overlay string) Option {
	return overlayOption(overlay)
}

type storageoptsOption session.StorageOptions

func (o storageoptsOption) apply(opts *options) {
	opts.storageopts = session.StorageOptions(o)
}

func WithStorageOptions(storageopts session.StorageOptions) Option {
	return storageoptsOption(storageopts)
}

type pathsOption []string

func (o pathsOption) apply(opts *options) {
	opts.paths = o
}

// WithPaths lists the files that differ between the old and the new
// repository, as slash-separated paths from their root: what
// git diff --no-renames --name-only prints between the two commits (a renamed
// file is listed under both names). Without it, or with a nil paths, the two
// repositories are walked and compared.
func WithPaths(paths []string) Option {
	return pathsOption(paths)
}

type orderOption []sourceTypes.SourceID

func (o orderOption) apply(opts *options) {
	opts.order = o
}

// WithOrder gives the IDs of the data sources of the db (the id of their
// datasource.json, not the name of their repository) in the order they were
// added, which is the order of the lock it was built from: every data source
// of the db must be named. It places the data source in the vulnerability
// roots it joins; without it, the data source is listed first in them, as
// one added after the others would be.
func WithOrder(order []sourceTypes.SourceID) Option {
	return orderOption(order)
}

type debugOption bool

func (o debugOption) apply(opts *options) {
	opts.debug = bool(o)
}

func WithDebug(debug bool) Option {
	return debugOption(debug)
}

// Update moves one data source of the db from the extracted repository at
// oldRoot, which the db was built from, to the one at newRoot, by applying
// the files that differ between the two. The db ends up holding what a db
// built with newRoot in place of oldRoot holds, without the other data
// sources being added again. Unlike an add, an update that failed part way
// is finished by running it again with the same repositories, paths and
// overlay, and it has to be before another update of the db.
func Update(oldRoot, newRoot string, opts ...Option) error {
	options := &options{
		dbtype:      "boltdb",
		dbpath:      filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		storageopts: session.StorageOptions{BoltDB: bolt.DefaultOptions},
		debug:       false,
	}
	for _, o := range opts {
		o.apply(options)
	}

	// Opening an overlay that is not there creates it, empty, and it is not
	// one of the db: a path given by mistake must leave no file behind.
	if options.overlay != "" {
		if _, err := os.Stat(options.overlay); err != nil {
			return errors.Wrapf(err, "stat overlay %s (vuls db overlay init creates it)", options.overlay)
		}
	}

	oldDir, err := os.OpenRoot(oldRoot)
	if err != nil {
		return errors.Wrapf(err, "open %s", oldRoot)
	}
	defer oldDir.Close()

	newDir, err := os.OpenRoot(newRoot)
	if err != nil {
		return errors.Wrapf(err, "open %s", newRoot)
	}
	defer newDir.Close()

	s, err := (&session.Config{
		Type:    options.dbtype,
		Path:    options.dbpath,
		Overlay: options.overlay,
		Debug:   options.debug,
		Options: options.storageopts,
	}).New()
	if err != nil {
		return errors.Wrap(err, "new db connection")
	}

	if err := s.Storage().Open(); err != nil {
		return errors.Wrap(err, "open db connection")
	}
	defer s.Storage().Close()

	slog.Info("Get Metadata")
	meta, err := s.Storage().GetMetadata()
	if err != nil {
		return errors.Wrap(err, "get metadata")
	}
	if meta == nil {
		return errors.New("db has no metadata")
	}
	sv, err := session.SchemaVersion(options.dbtype)
	if err != nil {
		return errors.Wrap(err, "get schema version")
	}
	if meta.SchemaVersion != sv {
		return errors.Errorf("unexpected schema version. expected: %d, actual: %d", sv, meta.SchemaVersion)
	}

	slog.Info("Update Data")
	if err := s.Storage().Update(dbTypes.SourceUpdate{
		Old:   oldDir.FS(),
		New:   newDir.FS(),
		Paths: options.paths,
		Order: options.order,
	}); err != nil {
		return errors.Wrapf(err, "update from %s to %s", oldRoot, newRoot)
	}

	return nil
}

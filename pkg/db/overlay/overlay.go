package overlay

import (
	"log/slog"
	"os"
	"path/filepath"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/MaineK00n/vuls2/pkg/db/session"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

type options struct {
	dbtype      string
	dbpath      string
	storageopts session.StorageOptions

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

type storageoptsOption session.StorageOptions

func (o storageoptsOption) apply(opts *options) {
	opts.storageopts = session.StorageOptions(o)
}

func WithStorageOptions(storageopts session.StorageOptions) Option {
	return storageoptsOption(storageopts)
}

type debugOption bool

func (o debugOption) apply(opts *options) {
	opts.debug = bool(o)
}

func WithDebug(debug bool) Option {
	return debugOption(debug)
}

// Init creates the overlay at path, or empties the overlay that is there, and
// makes the db as it is now its base: the db file as of this call is what the
// overlay is to be read over, and what readers are to have. From then on,
// updates of the db given the overlay write to it the keys they put or
// delete. A file that is not an overlay is left as it is, and so is the
// overlay when an update of the db did not finish.
func Init(path string, opts ...Option) error {
	s, err := open(path, opts...)
	if err != nil {
		return errors.Wrap(err, "open db")
	}
	defer s.Storage().Close()

	slog.Info("Initialize Overlay", "overlay", path)
	if err := s.Storage().InitOverlay(); err != nil {
		return errors.Wrapf(err, "initialize overlay %s", path)
	}
	return nil
}

// Apply writes into the db what the overlay at path holds: a base becomes
// the db the overlay was written beside, which can be read without the
// overlay and updated with it. The db must be the base of the overlay, or
// hold what the overlay holds already.
func Apply(path string, opts ...Option) error {
	// Opening an overlay that is not there creates it, empty.
	if _, err := os.Stat(path); err != nil {
		return errors.Wrapf(err, "stat overlay %s", path)
	}

	s, err := open(path, opts...)
	if err != nil {
		return errors.Wrap(err, "open db")
	}
	defer s.Storage().Close()

	slog.Info("Apply Overlay", "overlay", path)
	if err := s.Storage().ApplyOverlay(); err != nil {
		return errors.Wrapf(err, "apply overlay %s", path)
	}
	return nil
}

func open(path string, opts ...Option) (*session.Session, error) {
	options := &options{
		dbtype:      "boltdb",
		dbpath:      filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		storageopts: session.StorageOptions{BoltDB: bolt.DefaultOptions},
		debug:       false,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if path == "" {
		return nil, errors.New("overlay path is empty")
	}

	s, err := (&session.Config{
		Type:    options.dbtype,
		Path:    options.dbpath,
		Overlay: path,
		Debug:   options.debug,
		Options: options.storageopts,
	}).New()
	if err != nil {
		return nil, errors.Wrap(err, "new db connection")
	}

	if err := s.Storage().Open(); err != nil {
		return nil, errors.Wrap(err, "open db connection")
	}
	return s, nil
}

package overlay

import (
	"path/filepath"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	utilflag "github.com/MaineK00n/vuls2/pkg/cmd/util/flag"
	db "github.com/MaineK00n/vuls2/pkg/db/overlay"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "overlay",
		Short: "Vuls DB Overlay Operation",
		Long: heredoc.Doc(`
		An overlay is a small db that holds what changed in a vuls db since a
		copy of it, the base, was distributed: the value of every key put
		since, and a mark for every key deleted. Read together, the base and
		the overlay are the db. A reader that has the base, which is large,
		is then up to date once it has fetched the overlay.

		  vuls db overlay init     makes the db as it is now the base
		  vuls db update --overlay writes to the overlay what it writes to the db
		  vuls db overlay apply    writes the overlay into its base
		`),
	}

	cmd.AddCommand(newInitCmd(), newApplyCmd())

	return cmd
}

func newInitCmd() *cobra.Command {
	options := struct {
		dbtype utilflag.DBType
		dbpath string
		debug  bool
	}{
		dbtype: utilflag.DBTypeBoltDB,
		dbpath: filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		debug:  false,
	}

	cmd := &cobra.Command{
		Use:   "init <overlay>",
		Short: "start an overlay of vuls db",
		Long: heredoc.Doc(`
		Create the overlay, or empty it, and make the db as it is now its
		base. Distribute a copy of the db file made at this point: it is what
		the overlay is read over. Updates of the db given the overlay then
		write to it the keys they put or delete.
		`),
		Example: heredoc.Doc(`
		$ vuls db overlay init vuls.overlay.db
		$ vuls db overlay init vuls.overlay.db --dbpath vuls.db
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := db.Init(args[0], db.WithDBType(options.dbtype.String()), db.WithDBPath(options.dbpath), db.WithDebug(options.debug)); err != nil {
				return errors.Wrap(err, "db overlay init")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.dbtype, "dbtype", "", "vuls db type (default: boltdb, accepts: [boltdb])")
	_ = cmd.RegisterFlagCompletionFunc("dbtype", utilflag.DBTypeCompletion)
	cmd.Flags().StringVarP(&options.dbpath, "dbpath", "", options.dbpath, "vuls db path")
	cmd.Flags().BoolVarP(&options.debug, "debug", "d", options.debug, "debug mode")

	return cmd
}

func newApplyCmd() *cobra.Command {
	options := struct {
		dbtype utilflag.DBType
		dbpath string
		debug  bool
	}{
		dbtype: utilflag.DBTypeBoltDB,
		dbpath: filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		debug:  false,
	}

	cmd := &cobra.Command{
		Use:   "apply <overlay>",
		Short: "write an overlay into its vuls db",
		Long: heredoc.Doc(`
		Write into the db what the overlay holds, in one transaction. The db
		must be the base of the overlay; it becomes the db the overlay was
		written beside, which can be read without the overlay and updated
		with it. Applying an overlay again changes nothing.
		`),
		Example: heredoc.Doc(`
		$ vuls db overlay apply vuls.overlay.db
		$ vuls db overlay apply vuls.overlay.db --dbpath vuls.db
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := db.Apply(args[0], db.WithDBType(options.dbtype.String()), db.WithDBPath(options.dbpath), db.WithDebug(options.debug)); err != nil {
				return errors.Wrap(err, "db overlay apply")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.dbtype, "dbtype", "", "vuls db type (default: boltdb, accepts: [boltdb])")
	_ = cmd.RegisterFlagCompletionFunc("dbtype", utilflag.DBTypeCompletion)
	cmd.Flags().StringVarP(&options.dbpath, "dbpath", "", options.dbpath, "vuls db path")
	cmd.Flags().BoolVarP(&options.debug, "debug", "d", options.debug, "debug mode")

	return cmd
}

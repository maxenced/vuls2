package update

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	utilflag "github.com/MaineK00n/vuls2/pkg/cmd/util/flag"
	db "github.com/MaineK00n/vuls2/pkg/db/update"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

func NewCmd() *cobra.Command {
	options := struct {
		dbtype  utilflag.DBType
		dbpath  string
		overlay string
		changes string
		order   []string
		debug   bool
	}{
		dbtype: utilflag.DBTypeBoltDB,
		dbpath: filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		debug:  false,
	}

	cmd := &cobra.Command{
		Use:   "update <old extracted repository> <new extracted repository>",
		Short: "update a data source of vuls db",
		Long: heredoc.Doc(`
		Move one data source of a vuls db from the extracted repository the db
		was built from to a newer one, by applying only the files that differ
		between the two. The db ends up holding what a db built with the new
		repository in place of the old one holds, and the other data sources
		are not added again.

		Both arguments are trees of the same extracted repository
		(datasource.json at their root), such as two work trees of it at two
		commits. The db must hold the data source already: add it otherwise.

		--changes names a file ("-" reads stdin) that lists the files that
		differ, one path from the root of the repository per line, or
		NUL-separated:

		  git -C <repository> diff --no-renames --name-only -z <old commit> <new commit>

		--no-renames is needed: without it, git lists a renamed file under its
		new name only, and what the old file held would stay in the db. With
		--changes, only the listed files and datasource.json are read: the two
		trees need not hold the other files of the repository.

		Paths the db does not read (datasource.json, a README) are skipped,
		and so are files that are the same in both trees; a listed file that
		neither tree has is an error. Without --changes, the two trees are
		walked and compared, which reads every file of both.

		The db must hold the data source as of the old repository: the commit
		in "extracted" of datasource.json tells when the db and the old
		repository both have one, the whole file does otherwise.

		A vulnerability root lists its data sources from the last added to the
		first. The data source keeps its place in the roots it is in already.
		--order places it in the roots it joins: it gives the IDs of the data
		sources of the db (the "id" of their datasource.json, not the name of
		their repository) in the order they were added, the order of the lock
		the db was built from, and has to name all of them. Without it, the
		data source is listed first in the roots it joins, as one added after
		the others would be: the db then holds the same data as one built from
		scratch, in another order in those roots.

		Each transaction leaves the db consistent, and applying a file twice
		changes nothing: an update that failed part way is finished by running
		it again with the same arguments. Until then the db holds some files
		of each repository, and another update of it is refused.

		--overlay names the overlay of the db (see vuls db overlay), which
		gets every key the update puts or deletes: a reader that has the base
		of the overlay then only needs the overlay to read what the db holds.
		`),
		Example: heredoc.Doc(`
		$ vuls db update vuls-data-extracted-arch.old vuls-data-extracted-arch
		$ git -C vuls-data-extracted-arch diff --no-renames --name-only -z HEAD~1 HEAD | vuls db update vuls-data-extracted-arch.old vuls-data-extracted-arch --changes -
		$ vuls db update vuls-data-extracted-arch.old vuls-data-extracted-arch --overlay vuls.overlay.db
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := []db.Option{db.WithDBType(options.dbtype.String()), db.WithDBPath(options.dbpath), db.WithOverlay(options.overlay), db.WithDebug(options.debug)}
			if cmd.Flags().Changed("changes") {
				paths, err := readChanges(options.changes)
				if err != nil {
					return errors.Wrap(err, "read changes")
				}
				opts = append(opts, db.WithPaths(paths))
			}
			if len(options.order) > 0 {
				order := make([]sourceTypes.SourceID, 0, len(options.order))
				for _, id := range options.order {
					order = append(order, sourceTypes.SourceID(id))
				}
				opts = append(opts, db.WithOrder(order))
			}

			if err := db.Update(args[0], args[1], opts...); err != nil {
				return errors.Wrap(err, "db update")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.dbtype, "dbtype", "", "vuls db type (default: boltdb, accepts: [boltdb])")
	_ = cmd.RegisterFlagCompletionFunc("dbtype", utilflag.DBTypeCompletion)
	cmd.Flags().StringVarP(&options.dbpath, "dbpath", "", options.dbpath, "vuls db path")
	cmd.Flags().StringVarP(&options.overlay, "overlay", "", options.overlay, "overlay of the db, to write the changes to as well")
	cmd.Flags().StringVarP(&options.changes, "changes", "", options.changes, "file listing the paths that differ between the two repositories, one per line or NUL-separated (\"-\" reads stdin); without it the two trees are compared")
	cmd.Flags().StringSliceVarP(&options.order, "order", "", options.order, "IDs of the data sources of the db in the order they were added, comma-separated")
	cmd.Flags().BoolVarP(&options.debug, "debug", "d", options.debug, "debug mode")

	return cmd
}

// readChanges reads the list of changed paths at path, or from stdin for
// "-": NUL-separated when it holds a NUL (git diff --no-renames --name-only
// -z), one per line otherwise. It never returns nil, which would have the
// trees compared: an empty list means that no file differs.
func readChanges(path string) ([]string, error) {
	bs, err := func() ([]byte, error) {
		if path == "-" {
			return io.ReadAll(os.Stdin)
		}
		return os.ReadFile(path)
	}()
	if err != nil {
		return nil, errors.Wrapf(err, "read %s", path)
	}

	paths := []string{}
	if bytes.IndexByte(bs, 0) >= 0 {
		for p := range bytes.SplitSeq(bs, []byte{0}) {
			if len(p) > 0 {
				paths = append(paths, string(p))
			}
		}
		return paths, nil
	}
	for l := range strings.Lines(string(bs)) {
		p := strings.TrimRight(l, "\r\n")
		if p == "" {
			continue
		}
		// git quotes a path that has a special character in it, unless given
		// -z: the quoted form names no file of the trees.
		if strings.HasPrefix(p, `"`) {
			return nil, errors.Errorf("unexpected path %s: git quoted it, list the paths NUL-separated instead (git diff -z)", p)
		}
		paths = append(paths, p)
	}
	return paths, nil
}

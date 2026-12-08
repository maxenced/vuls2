package db

import (
	"github.com/spf13/cobra"

	addCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/add"
	buildCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/build"
	compressCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/compress"
	fetchCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/fetch"
	initCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/init"
	lockCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock"
	overlayCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/overlay"
	pushCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/push"
	searchCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/search"
	updateCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/update"
)

func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "db",
		Short: "Vuls DB Operation",
	}

	cmd.AddCommand(
		fetchCmd.NewCmd(), compressCmd.NewCmd(), pushCmd.NewCmd(),
		initCmd.NewCmd(), addCmd.NewCmd(), updateCmd.NewCmd(), overlayCmd.NewCmd(), buildCmd.NewCmd(),
		lockCmd.NewCmd(), searchCmd.NewCmd(),
	)

	return cmd
}

package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/spf13/cobra"
)

func newUpdateAWG(a *app.App) *cobra.Command {
	var config, router, conf, id string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "updateAWG",
		Short: "Import a VPN configuration onto an existing WireGuard interface",
		Args:  cobra.NoArgs,
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		for _, name := range []string{"config", "router", "conf-file", "interface-id"} {
			if strings.TrimSpace(cmd.Flags().Lookup(name).Value.String()) == "" {
				return fmt.Errorf("--%s must not be blank", name)
			}
		}
		diff, err := a.UpdateAWG(cmd.Context(), config, router, conf, id, dryRun)
		if err != nil || !dryRun {
			return err
		}
		if diff == "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No visible difference. Applying would still import the file; the private key is not compared.")
		} else {
			_, err = io.WriteString(cmd.OutOrStdout(), diff)
		}
		return err
	}
	cmd.Flags().StringVar(&config, "config", "", "Path to Tropa's router YAML")
	cmd.Flags().StringVar(&router, "router", "", "Router name from config")
	cmd.Flags().StringVar(&conf, "conf-file", "", "Path to the WireGuard or AWG .conf file")
	cmd.Flags().StringVar(&id, "interface-id", "", "ID of the existing WireGuard interface")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show the visible diff without backup, import or save")
	for _, name := range []string{"config", "router", "conf-file", "interface-id"} {
		cobra.CheckErr(cmd.MarkFlagRequired(name))
	}
	return cmd
}

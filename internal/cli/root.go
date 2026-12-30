package cli

import (
	"fmt"
	"io"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/spf13/cobra"
)

const DetailErrorFlag = "detailError"

func NewRoot(a *app.App, out, errOut io.Writer, copyExample func(io.Writer, bool) error) *cobra.Command {
	root := &cobra.Command{Use: "tropa", Short: "Manage VPN service routing on Netcraze/Keenetic", SilenceUsage: true, SilenceErrors: true, CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true}}
	root.SetOut(out)
	root.SetErr(errOut)
	root.PersistentFlags().Bool(DetailErrorFlag, false, "Show original errors, which may contain sensitive information")
	root.AddCommand(newInit(a, out), &cobra.Command{Use: "info", Short: "Show active router and interfaces", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		info, err := a.Info(cmd.Context())
		if err != nil {
			return err
		}
		return printInfo(out, info)
	}})
	root.AddCommand(
		&cobra.Command{Use: "backup", Short: "Download the active router's saved configuration without changing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.Backup(cmd.Context()) }},
		&cobra.Command{Use: "updateRepo", Short: "Refresh the local service catalog", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.UpdateRepo(cmd.Context()) }},
		&cobra.Command{Use: "updateService", Short: "Replace the active VPN interface's service data", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.UpdateService(cmd.Context()) }},
		newCopyExample(copyExample), newDelete(a), newUpdateAWG(a),
	)
	return root
}

func newCopyExample(copyExample func(io.Writer, bool) error) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "copyExample",
		Short: "Copy example configuration files beside the executable",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return copyExample(cmd.OutOrStdout(), force)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "Replace existing files after saving old.* backups")
	return cmd
}

func newDelete(a *app.App) *cobra.Command {
	var domains, cidr bool
	cmd := &cobra.Command{Use: "deleteInterfaceData", Short: "Delete a type of data from the active VPN interface", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if domains == cidr {
			return fmt.Errorf("specify exactly one of --domains or --cidr")
		}
		kind := app.Domain
		if cidr {
			kind = app.CIDR
		}
		return a.DeleteInterfaceData(cmd.Context(), kind)
	}}
	cmd.Flags().BoolVar(&domains, "domains", false, "Delete DNS groups bound to the interface")
	cmd.Flags().BoolVar(&cidr, "cidr", false, "Delete static routes on the interface")
	return cmd
}

func newInit(a *app.App, out io.Writer) *cobra.Command {
	var router string
	cmd := &cobra.Command{Use: "init <config.yaml>", Short: "Select and verify a router", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		info, err := a.Init(cmd.Context(), args[0], router)
		if err != nil {
			return err
		}
		return printInfo(out, info)
	}}
	cmd.Flags().StringVar(&router, "router", "", "Router name from config (required)")
	cobra.CheckErr(cmd.MarkFlagRequired("router"))
	return cmd
}

func printInfo(out io.Writer, info app.RouterInfo) error {
	if _, err := fmt.Fprintf(out, "Router: %s\nNDMS: %s\n", info.Name, info.NDMS); err != nil {
		return err
	}
	for _, id := range info.InterfaceIDs {
		if _, err := fmt.Fprintln(out, id); err != nil {
			return err
		}
	}
	return nil
}

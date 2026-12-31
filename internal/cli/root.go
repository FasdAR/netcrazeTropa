package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/spf13/cobra"
)

const DetailErrorFlag = "detailError"

func NewRoot(a *app.App, out, errOut io.Writer, copyExample func(io.Writer, bool) error, version string) *cobra.Command {
	root := &cobra.Command{Use: "tropa", Short: "Manage VPN service routing on Netcraze/Keenetic", SilenceUsage: true, SilenceErrors: true, CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true}}
	root.SetOut(out)
	root.SetErr(errOut)
	root.PersistentFlags().Bool(DetailErrorFlag, false, "Show original errors, which may contain sensitive information")
	var infoRouter, backupRouter, serviceRouter string
	infoCmd := &cobra.Command{Use: "info", Short: "Show the selected router and its interfaces", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		info, err := a.Info(cmd.Context(), infoRouter)
		if err != nil {
			return err
		}
		return printInfo(out, info)
	}}
	backupCmd := &cobra.Command{Use: "backup", Short: "Download the selected router's saved configuration without changing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return a.Backup(cmd.Context(), backupRouter)
	}}
	serviceCmd := &cobra.Command{Use: "updateService", Short: "Replace service data on the selected router's VPN interface", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return a.UpdateService(cmd.Context(), serviceRouter)
	}}
	requireRouter(infoCmd, &infoRouter)
	requireRouter(backupCmd, &backupRouter)
	requireRouter(serviceCmd, &serviceRouter)
	root.AddCommand(infoCmd, backupCmd, serviceCmd,
		&cobra.Command{Use: "updateRepo", Short: "Refresh the local service catalog", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.UpdateRepo(cmd.Context()) }},
		newConfig(a), newVersion(version), newCopyExample(copyExample), newDelete(a), newUpdateAWG(a),
	)
	return root
}

func newVersion(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the app version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version)
			return err
		},
	}
}

func newConfig(a *app.App) *cobra.Command {
	config := &cobra.Command{Use: "config", Short: "Inspect the local configuration"}
	config.AddCommand(&cobra.Command{
		Use:   "routers",
		Short: "List configured routers and their authentication types",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			routers, err := a.RouterSummaries()
			if err != nil {
				return err
			}
			for _, r := range routers {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s - %s - %s\n", r.Name, r.URL, r.Auth); err != nil {
					return err
				}
			}
			return nil
		},
	})
	return config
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
	var router string
	cmd := &cobra.Command{Use: "deleteInterfaceData", Short: "Delete a type of data from the selected router's VPN interface", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if domains == cidr {
			return fmt.Errorf("specify exactly one of --domains or --cidr")
		}
		kind := app.Domain
		if cidr {
			kind = app.CIDR
		}
		return a.DeleteInterfaceData(cmd.Context(), router, kind)
	}}
	cmd.Flags().BoolVar(&domains, "domains", false, "Delete DNS groups bound to the interface")
	cmd.Flags().BoolVar(&cidr, "cidr", false, "Delete static routes on the interface")
	requireRouter(cmd, &router)
	return cmd
}

func requireRouter(cmd *cobra.Command, name *string) {
	cmd.Flags().StringVar(name, "router", "", "Router name from config.yaml beside the executable (required)")
	cobra.CheckErr(cmd.MarkFlagRequired("router"))
	run := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(*name) == "" {
			return fmt.Errorf("--router must not be blank")
		}
		return run(cmd, args)
	}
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

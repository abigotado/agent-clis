package cli

import (
	"github.com/abigotado/agent-clis/confluence-cli/internal/auth"
	"github.com/abigotado/agent-clis/confluence-cli/internal/errx"
	"github.com/spf13/cobra"
)

func (a *App) newAuthMigrateKeychainCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate-keychain",
		Short: "Retired: refuse and point to a new login",
		Long: "Keychain access migration is retired. For an existing --profile the command always fails with " +
			"KEYCHAIN_MIGRATION_RETIRED, with or without --yes or --dry-run. It never touches the Keychain " +
			"and never contacts Confluence. To replace a stored item, run auth login with a new API token, " +
			"then revoke the old token.",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.profileName == "" {
				return errx.ProfileRequired()
			}
			if a.registry == nil {
				return errx.Internal("profile registry is unavailable")
			}
			return translateLocal(auth.MigrateKeychain(cmd.Context(), a.registry, a.profileName), a.profileName)
		},
	}
}

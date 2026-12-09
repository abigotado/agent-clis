package cli

import (
	"strconv"
	"strings"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/application"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/output"
	"github.com/spf13/cobra"
)

type profileCapabilitiesView struct {
	Name                 string   `json:"name"`
	Capabilities         []string `json:"capabilities"`
	PreviousCapabilities []string `json:"previous_capabilities"`
	Changed              bool     `json:"changed"`
	State                string   `json:"state"`
	WritePolicy          string   `json:"write_policy"`
	ReadDefault          string   `json:"read_default"`
	WriteDefault         string   `json:"write_default"`
}

func newProfileCapabilitiesView(value application.ProfileCapabilitiesInfo) profileCapabilitiesView {
	return profileCapabilitiesView(value)
}

func (view profileCapabilitiesView) Fields() []output.Field {
	return []output.Field{
		{Name: "name", Value: view.Name, Raw: view.Name},
		{Name: "capabilities", Value: strings.Join(view.Capabilities, ","), Raw: view.Capabilities},
		{Name: "state", Value: view.State, Raw: view.State},
		{Name: "previous_capabilities", Value: strings.Join(view.PreviousCapabilities, ","), Raw: view.PreviousCapabilities, OnRequest: true},
		{Name: "changed", Value: strconv.FormatBool(view.Changed), Raw: view.Changed, OnRequest: true},
		{Name: "write_policy", Value: view.WritePolicy, Raw: view.WritePolicy, OnRequest: true},
		{Name: "read_default", Value: view.ReadDefault, Raw: view.ReadDefault, OnRequest: true},
		{Name: "write_default", Value: view.WriteDefault, Raw: view.WriteDefault, OnRequest: true},
	}
}

func (a *App) newProfileCapabilitiesCommand() *cobra.Command {
	command := commandGroup("capabilities", "Manage one profile's capability list")
	command.AddCommand(a.newProfileCapabilitiesSetCommand())
	return command
}

func (a *App) newProfileCapabilitiesSetCommand() *cobra.Command {
	var values []string
	command := &cobra.Command{
		Use: "set", Short: "Replace a profile's complete capability list", Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.requireProfile(); err != nil {
				return err
			}
			preview, err := a.service.SetProfileCapabilitiesInfo(cmd.Context(), a.profileName, values, false)
			if err != nil {
				return err
			}
			view := newProfileCapabilitiesView(preview)
			if err := a.out.Validate(view); err != nil {
				return err
			}
			if a.dryRun {
				return a.out.Success(view)
			}
			if !a.assumeYes {
				return errx.ConfirmRequired("profile capabilities set")
			}
			updated, err := a.service.SetProfileCapabilitiesInfo(cmd.Context(), a.profileName, values, true)
			if err != nil {
				return err
			}
			return a.out.Success(newProfileCapabilitiesView(updated))
		},
	}
	command.Flags().StringArrayVar(&values, "capability", nil, "capability in the complete replacement list; repeat per value")
	return command
}

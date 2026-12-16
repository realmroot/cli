package execution

import (
	"slices"
	"strings"
	"testing"

	"github.com/realmroot/cli/internal/catalog"
)

func TestPermittedScopeAlternativeUsesCompletePublishedAlternative(t *testing.T) {
	got, err := permittedScopeAlternative(
		[][]string{{"administration:write"}, {"metadata:read", "pull_requests:write"}},
		[]string{"metadata:read", "pull_requests:write"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"metadata:read", "pull_requests:write"}) {
		t.Fatalf("selected scopes = %v", got)
	}
	_, err = permittedScopeAlternative([][]string{{"administration:write"}}, []string{"metadata:read"})
	if err == nil || !strings.Contains(err.Error(), "outside the selected Resource Context") {
		t.Fatalf("error = %v", err)
	}
}

func TestMatchIntegrationAcceptsAndRefusesCloudflareWrapperForms(t *testing.T) {
	// [spec: cli/cloudflare-native-tool]
	t.Parallel()
	integrations := []catalog.ToolIntegration{
		{ID: "wrangler", Executables: []string{"wrangler", "npx", "pnpm"}, Protocol: "cloudflare-api-base"},
		{ID: "cf", Executables: []string{"cf", "npx", "pnpm"}, Protocol: "cloudflare-api-base"},
	}
	tests := []struct {
		name    string
		command []string
		want    string // expected integration ID, or "" when refused
	}{
		{"pnpm wrangler", []string{"pnpm", "wrangler", "--version"}, "wrangler"},
		{"pnpm exec wrangler", []string{"pnpm", "exec", "wrangler", "--version"}, "wrangler"},
		{"pnpm dlx wrangler", []string{"pnpm", "dlx", "wrangler", "--version"}, "wrangler"},
		{"npx wrangler", []string{"npx", "wrangler", "--version"}, "wrangler"},
		{"npx wrangler at a version", []string{"npx", "wrangler@3.113.0", "--version"}, "wrangler"},
		{"pnpm cf", []string{"pnpm", "cf", "zones", "list"}, "cf"},
		{"pnpm exec cf", []string{"pnpm", "exec", "cf", "zones", "list"}, "cf"},
		{"pnpm dlx cf", []string{"pnpm", "dlx", "cf", "zones", "list"}, "cf"},
		{"npx cf", []string{"npx", "cf", "zones", "list"}, "cf"},
		{"npx cf at a version", []string{"npx", "cf@1.2.3", "zones", "list"}, "cf"},
		{"pnpm install", []string{"pnpm", "install"}, ""},
		{"pnpm exec something else", []string{"pnpm", "exec", "something-else"}, ""},
		{"pnpm dlx something else", []string{"pnpm", "dlx", "something-else"}, ""},
		{"pnpm exec without a target", []string{"pnpm", "exec"}, ""},
		{"pnpm dlx without a target", []string{"pnpm", "dlx"}, ""},
		{"pnpm run", []string{"pnpm", "run", "wrangler"}, ""},
		{"pnpm version suffix", []string{"pnpm", "wrangler@3.113.0", "--version"}, ""},
		{"npx other", []string{"npx", "other"}, ""},
		{"npx suffix that is not a version", []string{"npx", "wrangler-plus", "--version"}, ""},
		{"npx without a target", []string{"npx"}, ""},
		{"npx wrangler with an empty version", []string{"npx", "wrangler@", "--version"}, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			integration, ok := matchIntegration(integrations, test.command)
			if test.want == "" {
				if ok {
					t.Fatalf("matchIntegration(%v) = %q, want refused", test.command, integration.ID)
				}
				return
			}
			if !ok || integration.ID != test.want {
				t.Fatalf("matchIntegration(%v) = %q, %v; want %q", test.command, integration.ID, ok, test.want)
			}
		})
	}
}

func TestExitErrorExplainsHowToRequestMissingNativeAuthority(t *testing.T) {
	errorText := (&ExitError{
		Code: 1, ResourceServer: "github",
		RequiredScopeAlternatives: [][]string{{"contents:write", "workflows:write"}},
	}).Error()
	for _, expected := range []string{
		"native command exited with status 1",
		"realmroot agent request --resource-server github --scope contents:write --scope workflows:write",
	} {
		if !strings.Contains(errorText, expected) {
			t.Fatalf("error = %q", errorText)
		}
	}
}

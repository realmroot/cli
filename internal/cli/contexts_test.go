package cli

import (
	"errors"
	"net/http"
	"os"
	"reflect"
	"testing"

	"github.com/realmroot/cli/internal/agent"
	"github.com/realmroot/cli/internal/catalog"
)

func TestResolveContextClearsAStaleSelectionWhenTheCatalogIsEmpty(t *testing.T) {
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	server := catalog.ResourceServer{
		CommandName: "github",
		ResourceURL: "https://api.example.com",
	}
	if err := service.StoreContext(server.ResourceURL, []map[string]any{{
		"type": "workspace", "identifier": "removed",
	}}); err != nil {
		t.Fatal(err)
	}

	selected, err := (&App{}).resolveContext(service, server, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if selected != nil {
		t.Fatalf("selected Context = %#v", selected)
	}
	if _, err := service.SelectedContext(server.ResourceURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale Context still exists: %v", err)
	}
}

func TestResolveContextUsesResourceTemplatesBeforeTheAccountIsConnected(t *testing.T) {
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	template := map[string]any{"type": "https://api.example.com/authorization-details/workspace"}
	server := catalog.ResourceServer{
		CommandName: "example", ResourceURL: "https://api.example.com", ConnectionStatus: "not_connected",
		AuthorizationDetails: []map[string]any{template},
	}

	selected, err := (&App{}).resolveContext(service, server, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || !sameDetails(template, selected) {
		t.Fatalf("selected Context = %#v", selected)
	}
}

func TestResolveContextGuidesAMissingContextIDToConnections(t *testing.T) {
	// [spec: cli/missing-context-guidance]
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	server := catalog.ResourceServer{
		CommandName: "github", ResourceURL: "https://api.example.com", ConnectionStatus: "connected",
	}
	existing := []catalog.AuthorizationDetail{{
		ID: "ctx_existing", Name: "existing-org", AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "701"},
	}}

	selected, err := (&App{}).resolveContext(service, server, existing, "ctx_missing")
	if selected != nil || err == nil {
		t.Fatalf("selected=%#v err=%v", selected, err)
	}
	want := `Context ID "ctx_missing" is not available; connect or update it in Realmroot Connections: https://id.example.com/connections`
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestResolveRequestContextNamesAnUncoveredContextForTheController(t *testing.T) {
	// [spec: cli/missing-context-guidance]
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	existing := []catalog.AuthorizationDetail{{
		ID: "ctx_existing", Name: "existing-org", AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "701"},
	}}
	server := catalog.ResourceServer{
		CommandName: "github", ResourceURL: "https://api.example.com", ConnectionStatus: "connected",
		AuthorizationDetails: []map[string]any{{"type": "installation"}},
	}

	selected, err := (&App{}).resolveRequestContext(service, server, existing, "eslsoft")
	want := []map[string]any{{"type": "installation", "identifier": "eslsoft"}}
	if err != nil || !reflect.DeepEqual(selected, want) {
		t.Fatalf("selected=%#v err=%v, want %#v", selected, err, want)
	}
	selected, err = (&App{}).resolveRequestContext(service, server, existing, "ctx_existing")
	if err != nil || !sameDetails(existing[0].AuthorizationDetail, selected) {
		t.Fatalf("published Context = %#v, %v", selected, err)
	}

	server.AuthorizationDetails = nil
	selected, err = (&App{}).resolveRequestContext(service, server, existing, "eslsoft")
	wantErr := `Context ID "eslsoft" is not available; connect or update it in Realmroot Connections: https://id.example.com/connections`
	if selected != nil || err == nil || err.Error() != wantErr {
		t.Fatalf("without a type: selected=%#v err=%v", selected, err)
	}
}

func TestContextByIDSelectsStableIDDespiteDuplicateNames(t *testing.T) {
	// [spec: cli/resource-server-context]
	details := []catalog.AuthorizationDetail{
		{ID: "ctx_first", Name: "wakatoken", AuthorizationDetail: map[string]any{"installation_id": "701"}},
		{ID: "ctx_second", Name: "wakatoken", AuthorizationDetail: map[string]any{"installation_id": "702"}},
	}
	selected, err := contextBySelector(details, "ctx_second")
	if err != nil || selected.AuthorizationDetail["installation_id"] != "702" {
		t.Fatalf("selected=%#v err=%v", selected, err)
	}
	if _, err := contextBySelector(details, "wakatoken"); err == nil || err.Error() != `Context ID "wakatoken" is not available` {
		t.Fatalf("name selection error = %v", err)
	}
}

func TestContextSelectorKeepsTemporaryNameCompatibilityOnlyWithoutIDs(t *testing.T) {
	detail := catalog.AuthorizationDetail{
		Name:                "legacy-workspace",
		AuthorizationDetail: map[string]any{"type": "workspace", "id": "workspace-1"},
	}
	selected, err := contextBySelector([]catalog.AuthorizationDetail{detail}, "LEGACY-WORKSPACE")
	if err != nil || !sameDetails(detail.AuthorizationDetail, []map[string]any{selected.AuthorizationDetail}) {
		t.Fatalf("selected=%#v err=%v", selected, err)
	}
}

func TestResolveContextAutomaticallyUsesOnlyContextWithoutSaving(t *testing.T) {
	// [spec: cli/resource-server-context]
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	server := catalog.ResourceServer{CommandName: "example", ResourceURL: "https://api.example.com"}
	detail := catalog.AuthorizationDetail{ID: "ctx_only", AuthorizationDetail: map[string]any{"type": "workspace", "id": "only"}}
	selected, err := (&App{}).resolveContext(service, server, []catalog.AuthorizationDetail{detail}, "")
	if err != nil || !sameDetails(detail.AuthorizationDetail, selected) {
		t.Fatalf("selected=%#v err=%v", selected, err)
	}
	if _, err := service.SelectedContext(server.ResourceURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("automatic selection was saved: %v", err)
	}
	if _, err := (&App{}).resolveContext(service, server, []catalog.AuthorizationDetail{detail}, "ctx_missing"); err == nil {
		t.Fatal("explicit missing Context must fail")
	}
	if err := service.StoreContext(server.ResourceURL, []map[string]any{{"type": "workspace", "id": "removed"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&App{}).resolveContext(service, server, []catalog.AuthorizationDetail{detail}, ""); err == nil {
		t.Fatal("stale selection must not switch to the only Context")
	}
}

func TestOverviewMarksOnlySelectedLegacyContext(t *testing.T) {
	// [spec: cli/resource-server-context]
	details := []catalog.AuthorizationDetail{
		{Name: "first", AuthorizationDetail: map[string]any{"type": "workspace", "id": "first"}},
		{Name: "second", AuthorizationDetail: map[string]any{"type": "workspace", "id": "second"}},
	}
	for _, compact := range []bool{false, true} {
		server := catalog.ResourceServer{CommandName: "example"}
		if compact {
			server.Scopes = make([]catalog.Scope, 252)
		}
		overview := buildResourceServerOverview(server, details, nil, discoveryOptions{}, []map[string]any{details[1].AuthorizationDetail})
		if len(overview.Contexts) != 2 || overview.Contexts[0].Current || !overview.Contexts[1].Current {
			t.Fatalf("compact=%v contexts=%#v", compact, overview.Contexts)
		}
	}
}

func TestResolveExecContextUsesTheContextThatCoversTheCommandTarget(t *testing.T) {
	// [spec: cli/native-tool-target-context]
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	server := catalog.ResourceServer{CommandName: "github", ResourceURL: "https://api.example.com", ConnectionStatus: "connected"}
	personal := catalog.AuthorizationDetail{Name: "saltbo", AuthorizedScopes: []string{"contents:write"},
		AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "1", "account_login": "saltbo"}}
	organization := catalog.AuthorizationDetail{Name: "bonaysoft", AuthorizedScopes: []string{"contents:write"},
		AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "2", "account_login": "bonaysoft"}}
	ungranted := catalog.AuthorizationDetail{ID: "ctx_waka", Name: "wakatoken",
		AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "3", "account_login": "wakatoken"}}
	details := []catalog.AuthorizationDetail{personal, organization, ungranted}
	if err := service.StoreContext(server.ResourceURL, []map[string]any{personal.AuthorizationDetail}); err != nil {
		t.Fatal(err)
	}
	selector := &catalog.ToolIntegration{ID: "gh", Executables: []string{"gh"}, Protocol: "github-http",
		ContextSelector: &catalog.ContextSelector{Target: "repository_owner", AuthorizationDetailField: "account_login"}}
	app := &App{}

	selected, err := app.resolveExecContext(service, server, details, "", selector, "BonaySoft")
	if err != nil || !sameDetails(organization.AuthorizationDetail, selected) {
		t.Fatalf("target Context = %#v, %v", selected, err)
	}
	for name, target := range map[string]struct {
		selector *catalog.ToolIntegration
		value    string
	}{"no target": {selector, ""}, "no selector": {nil, "bonaysoft"}} {
		selected, err := app.resolveExecContext(service, server, details, "", target.selector, target.value)
		if err != nil || !sameDetails(personal.AuthorizationDetail, selected) {
			t.Fatalf("%s: default Context = %#v, %v", name, selected, err)
		}
	}
	selected, err = app.resolveExecContext(service, server, details, "saltbo", selector, "bonaysoft")
	if err != nil || !sameDetails(personal.AuthorizationDetail, selected) {
		t.Fatalf("--context override = %#v, %v", selected, err)
	}

	_, err = app.resolveExecContext(service, server, details, "", selector, "someone")
	want := `no github Context covers repository owner "someone"; connect it in Realmroot Connections: https://id.example.com/connections, or choose another Context with --context <context-id> (list them with ` + "`realmroot toolbox github context`)"
	if err == nil || err.Error() != want {
		t.Fatalf("unmatched error = %v, want %s", err, want)
	}
	advertised := *selector
	advertised.NewContextURL = "https://github.com/apps/realmroot/installations/new"
	_, err = app.resolveExecContext(service, server, details, "", &advertised, "torvalds")
	want = `no github Context covers repository owner "torvalds"; ask the controller to add it at https://github.com/apps/realmroot/installations/new, then run the command again, or choose another Context with --context <context-id> (list them with ` + "`realmroot toolbox github context`)"
	if err == nil || err.Error() != want {
		t.Fatalf("unmatched error with a new Context URL = %v, want %s", err, want)
	}
	typed := server
	typed.AuthorizationDetails = []map[string]any{{"type": "installation"}}
	_, err = app.resolveExecContext(service, typed, details, "", &advertised, "someone")
	want = `no github Context covers repository owner "someone"; request access in it with ` + "`realmroot agent request --resource-server github --context someone --scope <scope> --reason <reason>`" + `, which asks the controller to connect it in one approval, or choose another Context with --context <context-id> (list them with ` + "`realmroot toolbox github context`)"
	if err == nil || err.Error() != want {
		t.Fatalf("unmatched error with a requestable type = %v, want %s", err, want)
	}
	_, err = app.resolveExecContext(service, server, details, "", selector, "wakatoken")
	want = `the github Context "wakatoken" covers repository owner "wakatoken", but the Agent has no authority in it; request it with ` + "`realmroot agent request --resource-server github --context ctx_waka --scope <scope>`"
	if err == nil || err.Error() != want {
		t.Fatalf("ungranted error = %v, want %s", err, want)
	}
}

func TestResolveContextKeepsASelectionWhoseCatalogContextWasEnriched(t *testing.T) {
	// [spec: cli/enriched-context-credentials]
	t.Setenv("REALMROOT_STATE_DIR", t.TempDir())
	service, err := agent.NewService("https://id.example.com", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	server := catalog.ResourceServer{CommandName: "github", ResourceURL: "https://api.example.com", ConnectionStatus: "connected"}
	stored := map[string]any{"type": "installation", "installation_id": "1", "account_login": "saltbo"}
	if err := service.StoreContext(server.ResourceURL, []map[string]any{stored}); err != nil {
		t.Fatal(err)
	}
	enriched := catalog.AuthorizationDetail{ID: "ctx_saltbo", Name: "saltbo",
		AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "1", "account_login": "saltbo", "identifier": "saltbo"}}
	other := catalog.AuthorizationDetail{ID: "ctx_other", Name: "other",
		AuthorizationDetail: map[string]any{"type": "installation", "installation_id": "2", "account_login": "other", "identifier": "other"}}
	details := []catalog.AuthorizationDetail{other, enriched}

	selected, err := (&App{}).resolveContext(service, server, details, "")
	if err != nil || !sameDetails(enriched.AuthorizationDetail, selected) {
		t.Fatalf("selected = %#v, %v", selected, err)
	}
	if items := listContexts(details, []map[string]any{stored}); items[0].Current || !items[1].Current {
		t.Fatalf("current flags = %#v", items)
	}

	changed := enriched
	changed.AuthorizationDetail = map[string]any{"type": "installation", "installation_id": "3", "account_login": "saltbo", "identifier": "saltbo"}
	if _, err := (&App{}).resolveContext(service, server, []catalog.AuthorizationDetail{other, changed}, ""); err == nil {
		t.Fatal("a Context whose stored member changed must not stay selected")
	}
}

func sameDetails(detail map[string]any, selected []map[string]any) bool {
	return len(selected) == 1 && reflect.DeepEqual(detail, selected[0])
}

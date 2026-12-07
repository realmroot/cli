package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/realmroot/cli/internal/agent"
	"github.com/realmroot/cli/internal/buildinfo"
	"github.com/realmroot/cli/internal/catalog"
	restish "github.com/saltbo/restish/v2"
	"github.com/saltbo/restish/v2/config"
)

func TestPrepareGenericIdempotencyLeavesUnprotectedOperationUnchanged(t *testing.T) {
	args := []string{"post", "https://api.example.com/tasks", "title:example"}

	prepared, err := prepareGenericIdempotency(restish.OperationInspection{}, args)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prepared, args) {
		t.Fatalf("prepared args = %#v, want unchanged %#v", prepared, args)
	}
}

func TestPrepareGenericIdempotencyInjectsRFC8941Key(t *testing.T) {
	args := []string{"post", "https://api.example.com/tasks", "title:example"}

	prepared, err := prepareGenericIdempotency(restish.OperationInspection{RequiresIdempotencyKey: true}, args)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prepared[:len(args)], args) {
		t.Fatalf("prepared prefix = %#v, want original args %#v", prepared[:len(args)], args)
	}
	if len(prepared) != len(args)+2 || prepared[len(args)] != "--rsh-header" {
		t.Fatalf("prepared args = %#v, want generated header only", prepared)
	}
	header := strings.TrimPrefix(prepared[len(args)+1], "Idempotency-Key: ")
	if !regexp.MustCompile(`^"[0-9a-f]{32}"$`).MatchString(header) {
		t.Fatalf("generated Idempotency-Key = %q, want RFC 8941 quoted 128-bit hex string", header)
	}
}

func TestPrepareGenericIdempotencyPreservesExistingHeaderWithoutDuplication(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{name: "separate", args: []string{"post", "https://api.example.com/tasks", "--rsh-header", `iDeMpOtEnCy-KeY: "caller-key"`}},
		{name: "equals", args: []string{"post", "https://api.example.com/tasks", `--rsh-header=IDEMPOTENCY-KEY: "caller-key"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared, err := prepareGenericIdempotency(restish.OperationInspection{RequiresIdempotencyKey: true}, test.args)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(prepared[:len(test.args)], test.args) {
				t.Fatalf("prepared prefix = %#v, want existing header preserved %#v", prepared[:len(test.args)], test.args)
			}
			if !slices.Equal(prepared, test.args) {
				t.Fatalf("prepared args = %#v, want existing header unchanged %#v", prepared, test.args)
			}
		})
	}
}

func TestPrepareGenericIdempotencyGeneratesOneKeyPerLogicalCall(t *testing.T) {
	operation := restish.OperationInspection{RequiresIdempotencyKey: true}
	args := []string{"post", "https://api.example.com/tasks"}

	first, err := prepareGenericIdempotency(operation, args)
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareGenericIdempotency(operation, args)
	if err != nil {
		t.Fatal(err)
	}
	if first[len(args)+1] == second[len(args)+1] {
		t.Fatalf("independent logical calls reused Idempotency-Key %q", first[len(args)+1])
	}
}

func TestConfigureRestishPathsUsesVersionedCache(t *testing.T) {
	t.Setenv("RSH_CONFIG_DIR", "")
	t.Setenv("RSH_CACHE_DIR", "")
	if err := configureRestishPaths(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("RSH_CACHE_DIR"); !strings.HasSuffix(got, filepath.Join("realmroot", "restish", "v2")) {
		t.Fatalf("RSH_CACHE_DIR = %q", got)
	}
}

func TestRootHelpExposesOnlyProductCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{"agent", "toolbox", "version"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("help omitted %s:\n%s", expected, output)
		}
	}
	for _, hidden := range []string{"plugin", "cache", "cert"} {
		if strings.Contains(output, hidden) {
			t.Fatalf("help exposed %s:\n%s", hidden, output)
		}
	}
}

func TestRootHelpDocumentsDiagnosticLogLevel(t *testing.T) {
	// [spec: cli/cli-diagnostics]
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "--log-level") || !strings.Contains(stdout.String(), "trace, debug, info, warn, or error") {
		t.Fatalf("help omitted diagnostic log levels:\n%s", stdout.String())
	}
}

func TestVersionCommandReportsBuildInformation(t *testing.T) {
	// [spec: cli/cli-version]
	original := buildinfo.Current()
	buildinfo.Version = "v0.2.0"
	buildinfo.Commit = "abc1234"
	buildinfo.BuildTime = "2026-08-11T18:00:00Z"
	t.Cleanup(func() {
		buildinfo.Version = original.Version
		buildinfo.Commit = original.Commit
		buildinfo.BuildTime = original.BuildTime
	})

	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"version", "--json"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := stdout.String(); !strings.Contains(got, `"version": "v0.2.0"`) ||
		!strings.Contains(got, `"commit": "abc1234"`) ||
		!strings.Contains(got, `"buildTime": "2026-08-11T18:00:00Z"`) {
		t.Fatalf("version output = %s", got)
	}

	stdout.Reset()
	command = New(&stdout, &stderr)
	command.SetArgs([]string{"version"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := stdout.String(); got != "realmroot v0.2.0\ncommit: abc1234\nbuilt: 2026-08-11T18:00:00Z\n" {
		t.Fatalf("text version output = %q", got)
	}
}

func TestAgentCommandRejectsUnsupportedSubcommands(t *testing.T) {
	// [spec: cli/invalid-command]
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"agent", "status"})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "unknown command \"status\"") {
		t.Fatalf("unsupported Agent command error = %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("unsupported Agent command printed successful output: %q", stdout.String())
	}
}

func TestAgentRequestHelpUsesControllerHandoffVocabulary(t *testing.T) {
	// [spec: cli/task-scoped-access-handoff]
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"agent", "request", "--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	if !strings.Contains(output, "--handoff") || !strings.Contains(output, "remote controller") {
		t.Fatalf("request help omitted handoff behavior:\n%s", output)
	}
	if strings.Contains(output, "--no-wait") {
		t.Fatalf("request help retained misleading flag:\n%s", output)
	}
}

func TestToolboxHelpDoesNotCallRealmroot(t *testing.T) {
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"toolbox", "--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "Discover and operate Resource Servers") {
		t.Fatalf("help = %q", stdout.String())
	}
	for _, hidden := range []string{"--profile", "--auth", "--print", "Restish", "restish", "--rsh-"} {
		if strings.Contains(stdout.String(), hidden) {
			t.Fatalf("help exposed %q:\n%s", hidden, stdout.String())
		}
	}
}

func TestToolboxHelpDocumentsLocalCommandSurface(t *testing.T) {
	// [spec: cli/toolbox-command-discovery]
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"toolbox", "--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{
		"platform [operation...]",
		"sync <resource-server>",
		"get|head|post|put|patch|delete <resource-server>/<path>",
		"<resource-server> context",
		"<resource-server> context show <context-id>",
		"<resource-server> context [use <context-id>|clear]",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("help omitted %q:\n%s", expected, output)
		}
	}
}

func TestAgentEnrollRequiresExplicitUsernameAndDocumentsOptionalNickname(t *testing.T) {
	// [spec: cli/agent-enrollment]
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"agent", "enroll"})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "--username is required") {
		t.Fatalf("enroll error = %v", err)
	}

	stdout.Reset()
	command = New(&stdout, &stderr)
	command.SetArgs([]string{"agent", "enroll", "--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"--username", "--nickname", "defaults to the detected runtime"} {
		if !strings.Contains(stdout.String(), expected) {
			t.Fatalf("enroll help omitted %q:\n%s", expected, stdout.String())
		}
	}
}

func TestExecHelpExplainsDiscoveryAndExecution(t *testing.T) {
	var stdout, stderr bytes.Buffer
	command := New(&stdout, &stderr)
	command.SetArgs([]string{"exec", "--help"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{
		"Run without arguments to list every available native command",
		"realmroot exec github",
		"realmroot exec github -- git fetch origin",
		"realmroot exec cloudflare -- wrangler deployments list",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("help omitted %q:\n%s", expected, output)
		}
	}
}

func TestParseToolboxFlags(t *testing.T) {
	app := &App{}
	args, err := app.parseToolboxFlags([]string{"--json", "--search", "list zones", "--scope=zone.read", "--content-type", "json", "--validate", "github", "repos", "get"})
	if err != nil || !app.json || app.search != "list zones" || app.scope != "zone.read" || strings.Join(args, " ") != "--rsh-content-type json --rsh-validate github repos get" {
		t.Fatalf("args=%v json=%v search=%q scope=%q err=%v", args, app.json, app.search, app.scope, err)
	}
}

func TestParseToolboxFlagsTranslatesPaginationControls(t *testing.T) {
	app := &App{}
	args, err := app.parseToolboxFlags([]string{
		"agent-kanban", "task", "list-tasks",
		"--page-size", "2",
		"--no-paginate",
		"--max-pages=1",
		"--max-items", "3",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "agent-kanban task list-tasks --page-size 2 --rsh-no-paginate --rsh-max-pages=1 --rsh-max-items 3"
	if strings.Join(args, " ") != want {
		t.Fatalf("args = %q, want %q", strings.Join(args, " "), want)
	}
}

func TestGeneratedListHelpDocumentsProductPaginationControls(t *testing.T) {
	// [spec: cli/generated-list-pagination]
	help := appendGeneratedPaginationHelp("Usage:\n  realmroot toolbox agent-kanban task list-tasks [flags]\n\nFlags:\n      --page-size int   items per page\n", restish.OperationInspection{
		ID: "listTasks", Command: []string{"task", "list-tasks"}, Method: http.MethodGet,
	})
	for _, expected := range []string{
		"--page-size int",
		"automatically follow pagination links",
		"--page-size for per-page size",
		"--max-items for a total item cap",
		"--no-paginate",
		"--max-pages int",
		"--max-items int",
		"maximum total items",
	} {
		if !strings.Contains(help, expected) {
			t.Fatalf("help omitted %q:\n%s", expected, help)
		}
	}
	if strings.Contains(help, "--rsh-") {
		t.Fatalf("help exposed internal flag:\n%s", help)
	}
}

func TestGeneratedWriteOperationHelpOmitsPaginationControls(t *testing.T) {
	help := "Usage:\n  realmroot toolbox agent-kanban task create-task [flags]\n"
	got := appendGeneratedPaginationHelp(help, restish.OperationInspection{
		ID: "createTask", Command: []string{"task", "create-task"}, Method: http.MethodPost,
	})
	if got != help {
		t.Fatalf("write operation help gained pagination controls:\n%s", got)
	}
}

func TestGeneratedOperationHelpExecutionPrintsPaginationOnce(t *testing.T) {
	var stdout, stderr bytes.Buffer
	runtime := newEmbeddedGeneratedListRuntime(t, &stdout, &stderr, nil)
	helpWriter := &operationHelpWriter{
		out:       &stdout,
		operation: restish.OperationInspection{ID: "listTasks", Command: []string{"task", "list-tasks"}, Method: http.MethodGet},
	}
	runtime.Stdout = helpWriter
	runtime.Stderr = productVocabularyWriter{out: &stderr}

	if err := runtime.Run([]string{"realmroot toolbox", "agent-kanban", "task", "list-tasks", "--help"}); err != nil {
		t.Fatal(toolboxRuntimeError{cause: err})
	}
	if err := helpWriter.Flush(); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, section := range []string{"Usage:", "Flags:", "Pagination Options:"} {
		if got := strings.Count(output, section); got != 1 {
			t.Fatalf("%q count = %d, want 1:\n%s", section, got, output)
		}
	}
	for _, expected := range []string{"automatically follow pagination links", "--page-size for per-page size", "--max-items for a total item cap"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("help omitted %q:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "--rsh-") {
		t.Fatalf("help exposed internal flag:\n%s", output)
	}
}

func TestProductVocabularyWriterRewritesPaginationWarnings(t *testing.T) {
	var stderr bytes.Buffer
	writer := productVocabularyWriter{out: &stderr}
	if _, err := writer.Write([]byte("pagination stopped at --rsh-max-pages=1; reached --rsh-max-items limit (3)\n")); err != nil {
		t.Fatal(err)
	}
	if got := stderr.String(); got != "pagination stopped at --max-pages=1; reached --max-items limit (3)\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestEmbeddedGeneratedListPaginationUsesTranslatedProductFlags(t *testing.T) {
	for _, test := range []struct {
		name         string
		flags        []string
		wantRequests int
		wantWarning  string
		wantItems    []string
	}{
		{
			name: "first page only",
			flags: []string{
				"--no-paginate",
			},
			wantRequests: 1,
			wantItems:    []string{`"id": 1`, `"id": 2`},
		},
		{
			name: "max pages warning",
			flags: []string{
				"--max-pages", "1",
			},
			wantRequests: 1,
			wantWarning:  "pagination stopped at --max-pages=1; pass 0 for unlimited",
			wantItems:    []string{`"id": 1`, `"id": 2`},
		},
		{
			name: "max items total",
			flags: []string{
				"--max-items", "3",
			},
			wantRequests: 2,
			wantWarning:  "reached --max-items limit (3); stopping pagination",
			wantItems:    []string{`"id": 1`, `"id": 2`, `"id": 3`},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr, requests := runEmbeddedGeneratedList(t, test.flags...)
			if *requests != test.wantRequests {
				t.Fatalf("requests = %d, want %d; stdout=%s stderr=%s", *requests, test.wantRequests, stdout, stderr)
			}
			for _, item := range test.wantItems {
				if !strings.Contains(stdout, item) {
					t.Fatalf("stdout omitted %q:\n%s", item, stdout)
				}
			}
			if test.name == "max items total" && strings.Contains(stdout, `"id": 4`) {
				t.Fatalf("max-items output included fourth item:\n%s", stdout)
			}
			if test.wantWarning != "" && !strings.Contains(stderr, test.wantWarning) {
				t.Fatalf("stderr omitted %q:\n%s", test.wantWarning, stderr)
			}
			if strings.Contains(stderr, "--rsh-") {
				t.Fatalf("stderr exposed internal flag:\n%s", stderr)
			}
		})
	}
}

func runEmbeddedGeneratedList(t *testing.T, publicFlags ...string) (string, string, *int) {
	t.Helper()
	requests := 0
	var stdout, stderr bytes.Buffer
	runtime := newEmbeddedGeneratedListRuntime(t, &stdout, &stderr, &requests)
	app := &App{}
	args, err := app.parseToolboxFlags(append([]string{"agent-kanban", "task", "list-tasks", "--page-size", "2", "--output", "json"}, publicFlags...))
	if err != nil {
		t.Fatal(err)
	}
	runtime.Stderr = productVocabularyWriter{out: &stderr}
	if err := runtime.Run(append([]string{"realmroot toolbox"}, args...)); err != nil {
		t.Fatal(toolboxRuntimeError{cause: err})
	}
	return stdout.String(), stderr.String(), &requests
}

func newEmbeddedGeneratedListRuntime(t *testing.T, stdout, stderr *bytes.Buffer, requests *int) *restish.CLI {
	t.Helper()
	t.Setenv("RSH_CONFIG_DIR", filepath.Join(t.TempDir(), "config"))
	t.Setenv("RSH_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/openapi.json":
			response.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(response, `{
				"openapi":"3.1.0",
				"info":{"title":"Agent Kanban","version":"1.0.0"},
				"paths":{
					"/tasks":{
						"get":{
							"operationId":"listTasks",
							"tags":["task"],
							"summary":"List tasks",
							"parameters":[
								{"name":"page","in":"query","schema":{"type":"integer"}},
								{"name":"pageSize","in":"query","schema":{"type":"integer"}}
							],
							"responses":{"200":{"description":"OK"}}
						}
					}
				}
			}`)
		case "/tasks":
			page := request.URL.Query().Get("page")
			if page == "" {
				page = "1"
			}
			if got := request.URL.Query().Get("pageSize"); got != "2" {
				t.Fatalf("pageSize = %q, want 2", got)
			}
			response.Header().Set("Content-Type", "application/json")
			switch page {
			case "1":
				if requests != nil {
					(*requests)++
				}
				response.Header().Set("Link", fmt.Sprintf(`<%s/tasks?page=2&pageSize=2>; rel="next"`, server.URL))
				fmt.Fprint(response, `{"items":[{"id":1},{"id":2}],"pagination":{"page":1}}`)
			case "2":
				if requests != nil {
					(*requests)++
				}
				response.Header().Set("Link", fmt.Sprintf(`<%s/tasks?page=3&pageSize=2>; rel="next"`, server.URL))
				fmt.Fprint(response, `{"items":[{"id":3},{"id":4}],"pagination":{"page":2}}`)
			default:
				if requests != nil {
					(*requests)++
				}
				fmt.Fprint(response, `{"items":[{"id":5}],"pagination":{"page":3}}`)
			}
		default:
			http.NotFound(response, request)
		}
	}))
	t.Cleanup(server.Close)

	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	app := &App{stdout: stdout, stderr: stderr}
	runtime, err := app.newRestishRuntime(service, &restish.Config{APIs: map[string]*restish.APIConfig{
		"agent-kanban": {
			BaseURL: server.URL, SpecURL: server.URL + "/openapi.json", UnauthenticatedSpec: true,
			CommandLayout: "tags", Pagination: &config.PaginationConfig{ItemsPath: "items"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

func TestParseExecFlagsPreservesNativeArgumentsAfterSeparator(t *testing.T) {
	app := &App{}
	args, options, err := app.parseExecFlags([]string{"--json", "--context", "realmroot", "github", "--", "gh", "pr", "list", "--json"})
	if err != nil || !app.json || strings.Join(args, " ") != "github -- gh pr list --json" {
		t.Fatalf("args=%v json=%v err=%v", args, app.json, err)
	}
	if options.context != "realmroot" {
		t.Fatalf("options = %#v", options)
	}
}

func TestParseExecFlagsConsumesLogLevelBeforeNativeSeparator(t *testing.T) {
	app := &App{}
	args, _, err := app.parseExecFlags([]string{"--log-level", "trace", "github", "--", "gh", "api", "--log-level", "debug"})
	if err != nil || app.logLevel != "trace" || strings.Join(args, " ") != "github -- gh api --log-level debug" {
		t.Fatalf("args=%v logLevel=%q err=%v", args, app.logLevel, err)
	}
}

func TestResourceServerContextUsesDisplayContractWithoutRawDetails(t *testing.T) {
	// [spec: cli/resource-server-context]
	details := []catalog.AuthorizationDetail{{
		ID: "ctx_github_realmroot", Name: "realmroot", Description: "Organization GitHub App installation",
		AuthorizationDetail:        map[string]any{"type": "github_installation", "installation_id": "42"},
		Metadata:                   map[string]string{"accountType": "Organization"},
		AccountAuthorizationStatus: "authorized", AuthorizedScopes: []string{"issues:read"},
	}}
	selected := []map[string]any{{"type": "github_installation", "installation_id": "42"}}
	summaries := listContexts(details, selected)
	encoded, err := json.Marshal(summaries)
	if err != nil {
		t.Fatal(err)
	}
	output := string(encoded)
	if !summaries[0].Current || !strings.Contains(output, `"id":"ctx_github_realmroot"`) || !strings.Contains(output, `"name":"realmroot"`) ||
		strings.Contains(output, "installation_id") || strings.Contains(output, "authorizationDetail") {
		t.Fatalf("Context summaries = %s", output)
	}
}

func TestResourceServerSyncRefreshesCachedOpenAPICommands(t *testing.T) {
	// [spec: cli/resource-server-sync]
	t.Setenv("RSH_CONFIG_DIR", filepath.Join(t.TempDir(), "config"))
	t.Setenv("RSH_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	updated := false
	specRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/openapi.json" {
			http.NotFound(response, request)
			return
		}
		specRequests++
		response.Header().Set("Cache-Control", "max-age=3600")
		response.Header().Set("Content-Type", "application/json")
		operationID := "getOldCommand"
		if updated {
			operationID = "getNewCommand"
		}
		fmt.Fprintf(response, `{"openapi":"3.1.0","info":{"title":"Commands","version":"1.0.0"},"paths":{"/command":{"get":{"operationId":%q,"responses":{"200":{"description":"OK"}}}}}}`, operationID)
	}))
	defer server.Close()

	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	config := &restish.Config{APIs: map[string]*restish.APIConfig{
		"github": {BaseURL: server.URL, SpecURL: server.URL + "/openapi.json", UnauthenticatedSpec: true},
	}}
	app := &App{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	inspect := func() restish.APIInspection {
		runtime, runtimeErr := app.newRestishRuntime(service, config)
		if runtimeErr != nil {
			t.Fatal(runtimeErr)
		}
		inspection, inspectErr := runtime.InspectAPI(t.Context(), "github", "default")
		if inspectErr != nil {
			t.Fatal(inspectErr)
		}
		return inspection
	}

	if got := inspect().Operations[0].ID; got != "getOldCommand" {
		t.Fatalf("initial operation = %q", got)
	}
	updated = true
	if got := inspect().Operations[0].ID; got != "getOldCommand" || specRequests != 1 {
		t.Fatalf("cached operation = %q, spec requests = %d", got, specRequests)
	}
	if err := app.syncResourceServerConfig(service, config, "github"); err != nil {
		t.Fatal(err)
	}
	if got := inspect().Operations[0].ID; got != "getNewCommand" || specRequests != 2 {
		t.Fatalf("synced operation = %q, spec requests = %d", got, specRequests)
	}
}

func TestParseExecFlagsAcceptsRealmrootOriginBeforeSeparator(t *testing.T) {
	app := &App{}
	args, _, err := app.parseExecFlags([]string{"--realmroot-origin=https://id.example", "github"})
	if err != nil || app.origin != "https://id.example" || strings.Join(args, " ") != "github" {
		t.Fatalf("args=%v origin=%q err=%v", args, app.origin, err)
	}
}

func TestParseToolboxFlagsRejectsInternalAndRemovedProductOptions(t *testing.T) {
	for _, args := range [][]string{{"--rsh-profile", "staging"}, {"--profile", "staging"}, {"--profile=staging"}, {"--auth", "oauth"}, {"--auth=oauth"}, {"--print", "h"}, {"--print=h"}} {
		if _, err := (&App{}).parseToolboxFlags(args); err == nil {
			t.Fatalf("options %v were accepted", args)
		}
	}
}

func TestParseToolboxFlagsIncludesResponseHeadersThroughProductOption(t *testing.T) {
	args, err := (&App{}).parseToolboxFlags([]string{"github", "repos", "get", "--include"})
	if err != nil || strings.Join(args, " ") != "github repos get --rsh-print hb" {
		t.Fatalf("args=%v err=%v", args, err)
	}
}

func TestParseToolboxFlagsPreservesArgumentsAfterSeparator(t *testing.T) {
	app := &App{}
	args, err := app.parseToolboxFlags([]string{"post", "https://example.com", "--", "--no-browser"})
	if err != nil || app.noBrowser || strings.Join(args, " ") != "post https://example.com -- --no-browser" {
		t.Fatalf("args=%v noBrowser=%v err=%v", args, app.noBrowser, err)
	}
}

func TestParseToolboxFlagsPreservesOperationScopeFlag(t *testing.T) {
	app := &App{}
	args, err := app.parseToolboxFlags([]string{"cloudflare", "workers", "list", "--scope", "provider-value"})
	if err != nil || app.scope != "" || strings.Join(args, " ") != "cloudflare workers list --scope provider-value" {
		t.Fatalf("args=%v discoveryScope=%q err=%v", args, app.scope, err)
	}
}

func TestToolboxRejectsScopeOverridesForOperations(t *testing.T) {
	for _, args := range [][]string{
		{"toolbox", "linear", "--scope", "issues:create", "execute-linear-graphql-request", "{}"},
		{"toolbox", "get", "--scope", "resource-servers:read", "https://id.example/api/resource-servers"},
	} {
		var stdout, stderr bytes.Buffer
		command := New(&stdout, &stderr)
		command.SetArgs(args)
		err := command.Execute()
		if err == nil || !strings.Contains(err.Error(), "operation authority is selected automatically") {
			t.Fatalf("args=%v error=%v", args, err)
		}
	}
}

func TestParseToolboxFlagsRejectsEmptyDiscoveryQuery(t *testing.T) {
	app := &App{}
	if _, err := app.parseToolboxFlags([]string{"cloudflare", "--search", "  "}); err == nil {
		t.Fatal("expected empty --search to fail")
	}
}

func TestToolboxRuntimeErrorUsesProductVocabulary(t *testing.T) {
	err := toolboxRuntimeError{cause: errors.New("Restish rejected --rsh-output-format in restish config")}
	if got := err.Error(); got != "Toolbox rejected --output in toolbox config" {
		t.Fatalf("error = %q", got)
	}
}

func TestPrepareOperationCredentialsBindsOpenAPICredentialID(t *testing.T) {
	config := &restish.Config{APIs: map[string]*restish.APIConfig{
		"github": {Profiles: map[string]*restish.ProfileConfig{
			"default": {Auth: &restish.AuthConfig{Type: "dpop", Params: map[string]string{"source": "realmroot", "reference": "internal-reference"}}},
		}},
	}}
	inspection := githubOperationInspection()
	binding := &agent.CredentialBinding{Reference: "internal-reference", Scopes: []string{"issues:read"}}

	if err := prepareOperationCredentials(config, catalog.ResourceServer{CommandName: "github"}, inspection, []string{"issues", "issues-get", "realmroot", "toolbox"}, "default", binding); err != nil {
		t.Fatal(err)
	}
	profile := config.APIs["github"].Profiles["default"]
	credential := profile.Credentials["realmrootOidc"]
	if credential == nil {
		t.Fatalf("profile = %#v", profile)
	}
	auth := config.AuthProfiles[credential.AuthRef]
	if profile.Auth != nil || credential.Auth != nil || auth == nil || auth.Type != "dpop" {
		t.Fatalf("profile = %#v", profile)
	}
	if strings.Join(credential.Satisfies, " ") != "issues:read" {
		t.Fatalf("credential scopes = %#v", credential.Satisfies)
	}
}

func TestPrepareOperationCredentialsReplacesStaleProfileReference(t *testing.T) {
	config := &restish.Config{APIs: map[string]*restish.APIConfig{
		"github": {Profiles: map[string]*restish.ProfileConfig{
			"default": {Auth: &restish.AuthConfig{Type: "dpop", Params: map[string]string{"source": "realmroot", "reference": "stale-reference"}}},
		}},
	}}
	binding := &agent.CredentialBinding{Reference: "selected-reference", Scopes: []string{"issues:read"}}

	if err := prepareOperationCredentials(config, catalog.ResourceServer{CommandName: "github"}, githubOperationInspection(), []string{"issues", "issues-get"}, "default", binding); err != nil {
		t.Fatal(err)
	}
	credential := config.APIs["github"].Profiles["default"].Credentials["realmrootOidc"]
	if credential == nil {
		t.Fatal("credential was not bound")
	}
	auth := config.AuthProfiles[credential.AuthRef]
	if credential.Auth != nil || auth == nil || auth.Params["reference"] != "selected-reference" {
		t.Fatalf("credential = %#v", credential)
	}
}

func TestSelectedGenericResourceServerUsesMostSpecificURL(t *testing.T) {
	// [spec: cli/generic-resource-operation]
	servers := []catalog.ResourceServer{
		{CommandName: "root", ResourceURL: "https://api.example.com"},
		{CommandName: "platform", ResourceURL: "https://api.example.com/api"},
		{CommandName: "other", ResourceURL: "https://other.example.com/api"},
	}
	server, ok := selectedGenericResourceServer(servers, []string{"get", "https://api.example.com/api/resource-servers?limit=10"})
	if !ok || server.CommandName != "platform" {
		t.Fatalf("selected server = %#v, found = %t", server, ok)
	}
}

func TestSelectedGenericResourceServerUsesToolboxName(t *testing.T) {
	servers := []catalog.ResourceServer{
		{CommandName: "platform", ResourceURL: "https://api.example.com/api"},
		{CommandName: "github", ResourceURL: "https://api.example.com/github"},
	}
	server, ok := selectedGenericResourceServer(servers, []string{"get", "platform/resource-servers?limit=10"})
	if !ok || server.CommandName != "platform" {
		t.Fatalf("selected server = %#v, found = %t", server, ok)
	}
}

func TestSelectedGenericResourceServerRejectsSiblingAndUnknownURLs(t *testing.T) {
	servers := []catalog.ResourceServer{{CommandName: "platform", ResourceURL: "https://api.example.com/api"}}
	for _, target := range []string{
		"https://api.example.com/apiv2/resource-servers",
		"https://other.example.com/api/resource-servers",
		"not-a-url",
	} {
		if server, ok := selectedGenericResourceServer(servers, []string{"get", target}); ok {
			t.Fatalf("target %q selected %#v", target, server)
		}
	}
}

func TestSelectedGenericOperationMatchesMethodAndMostSpecificPath(t *testing.T) {
	// [spec: cli/generic-resource-operation]
	api := &restish.APIConfig{BaseURL: "https://api.example.com/api"}
	operations := []restish.OperationInspection{
		{ID: "templated", Method: "GET", Path: "/repos/{repo}"},
		{ID: "specific", Method: "GET", Path: "/repos/toolbox"},
		{ID: "wrong-method", Method: "POST", Path: "/repos/toolbox"},
	}
	operation, ok := selectedGenericOperation(api, "github", operations, []string{"get", "github/repos/toolbox?view=compact"}, "default")
	if !ok || operation.ID != "specific" {
		t.Fatalf("operation = %#v, found = %t", operation, ok)
	}
	operation, ok = selectedGenericOperation(api, "github", operations, []string{"get", "github/repos/another"}, "default")
	if !ok || operation.ID != "templated" {
		t.Fatalf("templated operation = %#v, found = %t", operation, ok)
	}
}

func TestSelectedGenericOperationRejectsUnpublishedAndAmbiguousPaths(t *testing.T) {
	api := &restish.APIConfig{BaseURL: "https://api.example.com/api"}
	if operation, ok := selectedGenericOperation(api, "platform", []restish.OperationInspection{{ID: "known", Method: "GET", Path: "/known"}}, []string{"get", "platform/unknown"}, "default"); ok {
		t.Fatalf("unpublished path selected %#v", operation)
	}
	ambiguous := []restish.OperationInspection{
		{ID: "first", Method: "GET", Path: "/repos/{owner}"},
		{ID: "second", Method: "GET", Path: "/repos/{name}"},
	}
	if operation, ok := selectedGenericOperation(api, "github", ambiguous, []string{"get", "github/repos/realmroot"}, "default"); ok {
		t.Fatalf("ambiguous path selected %#v", operation)
	}
}

func TestSelectedGenericOperationUsesConfiguredOperationBase(t *testing.T) {
	api := &restish.APIConfig{BaseURL: "https://drive.example/openapi", OperationBase: "/api"}
	operation, ok := selectedGenericOperation(
		api,
		"zpan",
		[]restish.OperationInspection{{ID: "list-objects", Method: "GET", Path: "/objects"}},
		[]string{"get", "https://drive.example/api/objects"},
		"default",
	)
	if !ok || operation.ID != "list-objects" {
		t.Fatalf("operation = %#v, found = %t", operation, ok)
	}
}

func TestBindProfileCredentialsSupportsGenericHTTPRequests(t *testing.T) {
	// [spec: cli/direct-resource-operation]
	config := &restish.Config{APIs: map[string]*restish.APIConfig{"platform": {}}}
	binding := agent.CredentialBinding{Reference: "selected-reference", Scopes: []string{"resource-servers:read"}}
	if err := bindProfileCredentials(config, catalog.ResourceServer{CommandName: "platform"}, githubOperationInspection(), "default", binding); err != nil {
		t.Fatal(err)
	}
	credential := config.APIs["platform"].Profiles["default"].Credentials["realmrootOidc"]
	if credential == nil {
		t.Fatal("credential was not bound")
	}
	auth := config.AuthProfiles[credential.AuthRef]
	if credential.Auth != nil || auth == nil || auth.Type != "dpop" || auth.Params["reference"] != binding.Reference || strings.Join(credential.Satisfies, " ") != "resource-servers:read" {
		t.Fatalf("credential = %#v", credential)
	}
}

func TestBindProfileCredentialsSeparatesRestishTokensByAgentSession(t *testing.T) {
	t.Setenv("AGENT", "codex")
	t.Setenv("AGENT_SESSION_ID", "")
	binding := agent.CredentialBinding{Reference: "selected-reference", Scopes: []string{"issues:read"}}
	bind := func(sessionID string) string {
		t.Helper()
		t.Setenv("CODEX_THREAD_ID", sessionID)
		config := &restish.Config{APIs: map[string]*restish.APIConfig{"github": {}}}
		if err := bindProfileCredentials(config, catalog.ResourceServer{CommandName: "github"}, githubOperationInspection(), "default", binding); err != nil {
			t.Fatal(err)
		}
		return config.APIs["github"].Profiles["default"].Credentials["realmrootOidc"].AuthRef
	}
	first := bind("thread-secret-1")
	second := bind("thread-secret-2")
	if first == second || strings.Contains(first, "thread-secret") || strings.Contains(second, "thread-secret") {
		t.Fatalf("session auth references = %q, %q", first, second)
	}
}

func TestOperationScopeAlternativesPreserveOAuthAlternatives(t *testing.T) {
	operation := githubOperationInspection().Operations[0]
	if got := operationCredentialScopeAlternatives(operation); len(got) != 2 || strings.Join(got[0], " ") != "issues:read" || strings.Join(got[1], " ") != "metadata:read" {
		t.Fatalf("scope alternatives = %#v", got)
	}
}

func TestOperationAuthoritySupportsStandardOpenIDKind(t *testing.T) {
	operation := restish.OperationInspection{
		ID: "listProjects",
		CredentialAlternatives: [][]restish.CredentialRequirementInspection{{{
			ID: "realmrootOidc", Kind: "openid", Needs: []string{"projects:read"},
		}}},
	}
	if got := operationCredentialScopeAlternatives(operation); len(got) != 1 || strings.Join(got[0], " ") != "projects:read" {
		t.Fatalf("scope alternatives = %#v", got)
	}
	if !operationCoveredByScopes(operation, []string{"projects:read"}) {
		t.Fatal("standard OpenID requirement not covered by matching authority")
	}

	config := &restish.Config{APIs: map[string]*restish.APIConfig{"ama": {}}}
	inspection := restish.APIInspection{Operations: []restish.OperationInspection{operation}}
	binding := agent.CredentialBinding{Reference: "selected-reference", Scopes: []string{"projects:read"}}
	if err := bindProfileCredentials(config, catalog.ResourceServer{CommandName: "ama"}, inspection, "default", binding); err != nil {
		t.Fatal(err)
	}
	credential := config.APIs["ama"].Profiles["default"].Credentials["realmrootOidc"]
	if credential == nil {
		t.Fatal("credential was not bound")
	}
	auth := config.AuthProfiles[credential.AuthRef]
	if credential.Auth != nil || auth == nil || auth.Type != "dpop" {
		t.Fatalf("credential = %#v", credential)
	}
}

func TestOperationAuthorityRejectsObsoleteOAuthDPoPKind(t *testing.T) {
	operation := restish.OperationInspection{CredentialAlternatives: [][]restish.CredentialRequirementInspection{{{
		ID: "oauth2", Kind: "oauth2-dpop", Needs: []string{"applications:read"},
	}}}}
	if got := operationCredentialScopeAlternatives(operation); len(got) != 0 {
		t.Fatalf("obsolete scope alternatives = %#v", got)
	}
	if operationCoveredByScopes(operation, []string{"applications:read"}) {
		t.Fatal("obsolete OAuth DPoP extension kind accepted Agent authority")
	}
}

type recordingOperationCredentialResolver struct {
	binding      agent.CredentialBinding
	err          error
	resource     string
	details      []map[string]any
	alternatives [][]string
	contextAware bool
}

func (r *recordingOperationCredentialResolver) BindingForAuthorizationContextScopeAlternatives(resource string, details []map[string]any, alternatives [][]string) (agent.CredentialBinding, error) {
	r.resource = resource
	r.details = details
	r.alternatives = alternatives
	r.contextAware = true
	return r.binding, r.err
}

func TestResolveOperationCredentialBindingSelectsExistingOfferForOperation(t *testing.T) {
	resolver := &recordingOperationCredentialResolver{binding: agent.CredentialBinding{
		Reference: "selected-reference", Scopes: []string{"issues:read"},
	}}
	server := catalog.ResourceServer{CommandName: "github", ResourceURL: "https://api.example.com/github"}

	binding, err := resolveOperationCredentialBinding(
		resolver,
		server,
		githubOperationInspection(),
		[]string{"issues", "issues-get"},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding == nil || binding.Reference != "selected-reference" || resolver.resource != server.ResourceURL ||
		!resolver.contextAware || len(resolver.details) != 0 || len(resolver.alternatives) != 2 || strings.Join(resolver.alternatives[0], " ") != "issues:read" {
		t.Fatalf("binding = %#v, resource = %q, details = %#v, alternatives = %#v", binding, resolver.resource, resolver.details, resolver.alternatives)
	}
}

func TestResolveOperationCredentialBindingDoesNotResolveHelp(t *testing.T) {
	resolver := &recordingOperationCredentialResolver{err: errors.New("resolver must not run")}
	binding, err := resolveOperationCredentialBinding(
		resolver,
		catalog.ResourceServer{CommandName: "github", ResourceURL: "https://api.example.com/github"},
		githubOperationInspection(),
		[]string{"issues", "issues-get", "--help"},
		nil,
	)
	if err != nil || binding != nil || resolver.resource != "" {
		t.Fatalf("binding = %#v, resource = %q, error = %v", binding, resolver.resource, err)
	}
}

func TestResolveOperationCredentialBindingReportsMissingExistingOffer(t *testing.T) {
	resolver := &recordingOperationCredentialResolver{err: os.ErrNotExist}
	_, err := resolveOperationCredentialBinding(
		resolver,
		catalog.ResourceServer{CommandName: "github", ResourceURL: "https://api.example.com/github"},
		githubOperationInspection(),
		[]string{"issues", "issues-get"},
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "no approved Agent authority") || !strings.Contains(err.Error(), "issues:read") {
		t.Fatalf("error = %v", err)
	}
}

func TestMissingOperationAuthorityUsesOnlyProductVocabulary(t *testing.T) {
	err := prepareOperationCredentials(
		&restish.Config{APIs: map[string]*restish.APIConfig{"github": {}}},
		catalog.ResourceServer{CommandName: "github"},
		githubOperationInspection(),
		[]string{"issues", "issues-get", "realmroot", "toolbox"},
		"default",
		nil,
	)
	if err == nil {
		t.Fatal("missing Agent authority was accepted")
	}
	message := err.Error()
	for _, expected := range []string{"Resource Server \"github\"", "issues:read OR metadata:read", "realmroot agent request"} {
		if !strings.Contains(message, expected) {
			t.Fatalf("error omitted %q: %s", expected, message)
		}
	}
	for _, internal := range []string{"profile", "credential binding", "realmrootOidc", "auth add", "Restish"} {
		if strings.Contains(message, internal) {
			t.Fatalf("error exposes %q: %s", internal, message)
		}
	}
}

func TestInsufficientOperationAuthorityReportsActiveAndRequiredScopes(t *testing.T) {
	binding := &agent.CredentialBinding{Reference: "internal-reference", Scopes: []string{"contents:read"}}
	err := prepareOperationCredentials(
		&restish.Config{APIs: map[string]*restish.APIConfig{"github": {}}},
		catalog.ResourceServer{CommandName: "github"},
		githubOperationInspection(),
		[]string{"issues", "issues-get"},
		"default",
		binding,
	)
	if err == nil || !strings.Contains(err.Error(), "active scopes: contents:read") || !strings.Contains(err.Error(), "required scopes: issues:read OR metadata:read") {
		t.Fatalf("error = %v", err)
	}
}

func TestOperationHelpDoesNotRequireAgentAuthority(t *testing.T) {
	err := prepareOperationCredentials(
		&restish.Config{APIs: map[string]*restish.APIConfig{"github": {}}},
		catalog.ResourceServer{CommandName: "github"},
		githubOperationInspection(),
		[]string{"issues", "issues-get", "--help"},
		"default",
		nil,
	)
	if err != nil {
		t.Fatalf("operation help required authority: %v", err)
	}
}

func githubOperationInspection() restish.APIInspection {
	return restish.APIInspection{Operations: []restish.OperationInspection{{
		ID: "issuesGet", Command: []string{"issues", "issues-get"}, Method: "GET", Path: "/repos/{owner}/{repo}/issues/{number}",
		CredentialAlternatives: [][]restish.CredentialRequirementInspection{
			{{ID: "realmrootOidc", Kind: "oauth2", Needs: []string{"issues:read"}}},
			{{ID: "realmrootOidc", Kind: "oauth2", Needs: []string{"metadata:read"}}},
		},
	}}}
}

func TestServicesUseBoundedHTTPClient(t *testing.T) {
	app := &App{origin: "https://id.realmroot.dev"}
	_, _, httpClient, err := app.services()
	if err != nil {
		t.Fatal(err)
	}
	if httpClient.Timeout != 30*time.Second {
		t.Fatalf("HTTP timeout = %s, want 30s", httpClient.Timeout)
	}
}

func TestResourceServerSummariesDoNotIncludePublishedScopes(t *testing.T) {
	summaries := summarizeResourceServers([]catalog.ResourceServer{{
		ID: "server-1", CommandName: "cloudflare", Identifier: "cloudflare", Name: "Cloudflare",
		ConnectionStatus: "connected", ConnectionScopes: []string{"zone.read"},
		Scopes: []catalog.Scope{{Value: "zone.read"}, {Value: "zone.write"}},
	}})
	encoded, err := json.Marshal(summaries)
	if err != nil {
		t.Fatal(err)
	}
	output := string(encoded)
	if strings.Contains(output, `"scopes"`) || strings.Contains(output, `"id"`) || strings.Contains(output, `"available"`) || !strings.Contains(output, `"scopeCount":2`) || !strings.Contains(output, `"connectedAccountScopes":["zone.read"]`) {
		t.Fatalf("summary JSON = %s", output)
	}
}

func TestEffectiveAuthorityDropsUnpublishedAndContextRevokedScopes(t *testing.T) {
	published := []catalog.Scope{{Value: "metadata:read"}, {Value: "contents:write"}}
	detail := catalog.AuthorizationDetail{
		AuthorizedScopes:  []string{"administration:write", "contents:write"},
		RequestableScopes: []string{"metadata:read"},
	}

	if got := contextAccountScopes(detail, published); !slices.Equal(got, []string{"contents:write", "metadata:read"}) {
		t.Fatalf("context account scopes = %v", got)
	}
	if got := effectivePublishedScopes([]string{"administration:write", "metadata:read"}, published); !slices.Equal(got, []string{"metadata:read"}) {
		t.Fatalf("effective authority scopes = %v", got)
	}
	if got := executionScopes(
		[]catalog.AuthorizationDetail{{
			AuthorizationDetail: map[string]any{"type": "github_installation", "installation_id": "7"},
			AuthorizedScopes:    []string{"administration:write", "contents:write"},
		}},
		[]map[string]any{{"type": "github_installation", "installation_id": "7"}},
		published,
	); !slices.Equal(got, []string{"contents:write"}) {
		t.Fatalf("execution scopes = %v", got)
	}
}

func TestSmallResourceServerOverviewIncludesCompleteInventory(t *testing.T) {
	server := catalog.ResourceServer{CommandName: "wallet", Scopes: []catalog.Scope{{Value: "wallet:read"}}}
	details := []catalog.AuthorizationDetail{{Name: "wallet"}}
	operations := []restish.OperationInspection{{ID: "showWallet", Command: []string{"wallet", "show"}, Method: "GET"}}

	overview := buildResourceServerOverview(server, details, operations, discoveryOptions{}, nil)

	if overview.Mode != overviewModeExpanded || len(overview.Scopes) != 1 || len(overview.Contexts) != 1 || len(overview.Operations) != 1 {
		t.Fatalf("overview = %#v", overview)
	}
}

func TestLargeResourceServerOverviewIsCompact(t *testing.T) {
	server := catalog.ResourceServer{CommandName: "cloudflare", ConnectionScopes: []string{"zone.read"}, Scopes: make([]catalog.Scope, 252)}
	operations := makeOperations(2652)

	overview := buildResourceServerOverview(server, nil, operations, discoveryOptions{}, nil)

	if overview.Mode != overviewModeCompact || len(overview.Scopes) != 0 || len(overview.Operations) != 0 {
		t.Fatalf("overview = %#v", overview)
	}
	if overview.ScopeCount != 252 || overview.OperationCount != 2652 {
		t.Fatalf("counts = scopes %d, operations %d", overview.ScopeCount, overview.OperationCount)
	}
}

func TestCompactOverviewKeepsBoundedAuthorizationDetails(t *testing.T) {
	server := catalog.ResourceServer{CommandName: "cloudflare", Scopes: make([]catalog.Scope, 252)}
	details := make([]catalog.AuthorizationDetail, maxCompactAuthorization+1)
	for index := range details {
		details[index] = catalog.AuthorizationDetail{Name: "account", AuthorizationDetail: map[string]any{"type": "cloudflare_account"}}
	}

	overview := buildResourceServerOverview(server, details, makeOperations(80), discoveryOptions{}, nil)

	if overview.Mode != overviewModeCompact || len(overview.Contexts) != maxCompactAuthorization || !overview.ContextTruncated {
		t.Fatalf("overview = %#v", overview)
	}
}

func TestResourceServerSearchIsBoundedAndKeepsOperationSecurity(t *testing.T) {
	server := catalog.ResourceServer{CommandName: "cloudflare", Scopes: make([]catalog.Scope, 252)}
	operations := makeOperations(80)
	for index := range operations {
		operations[index].Summary = "List worker routes"
		operations[index].CredentialAlternatives = [][]restish.CredentialRequirementInspection{{{ID: "oauth2", Needs: []string{"workers-routes.read"}}}}
	}

	overview := buildResourceServerOverview(server, nil, operations, discoveryOptions{Search: "worker routes"}, nil)

	if overview.Mode != overviewModeFiltered || overview.MatchCount != 80 || len(overview.Operations) != maxDiscoveryResults || !overview.Truncated {
		t.Fatalf("overview = %#v", overview)
	}
	if got := operationScopeSummary(overview.Operations[0]); got != "workers-routes.read" {
		t.Fatalf("scope summary = %q", got)
	}
}

func TestScopeFilterKeepsOnlyMatchingScopeAlternativesAndHidesCredentialSchemes(t *testing.T) {
	operations := []restish.OperationInspection{{
		ID: "getContent", Command: []string{"repos", "get-content"}, Method: "GET", Path: "/repos/{owner}/{repo}/contents/{path}",
		CredentialAlternatives: [][]restish.CredentialRequirementInspection{
			{{ID: "realmrootOidc", Kind: "oauth2", Needs: []string{"contents:read"}}},
			{{ID: "realmrootOidc", Kind: "oauth2", Needs: []string{"metadata:read"}}},
		},
	}}
	overview := buildResourceServerOverview(catalog.ResourceServer{CommandName: "github"}, nil, operations, discoveryOptions{Scope: "contents:read"}, nil)

	if got := operationScopeSummary(overview.Operations[0]); got != "contents:read" {
		t.Fatalf("scope summary = %q", got)
	}
	encoded, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	for _, internal := range []string{"realmrootOidc", "metadata:read", "credentialAlternatives"} {
		if strings.Contains(string(encoded), internal) {
			t.Fatalf("overview JSON exposed %q: %s", internal, encoded)
		}
	}
}

func TestResourceServerSearchDoesNotCombineTermsAcrossFields(t *testing.T) {
	operations := []restish.OperationInspection{
		{ID: "listCertificates", Command: []string{"zone", "certificates"}, Summary: "List certificates"},
		{ID: "listZones", Command: []string{"zone", "list"}, Summary: "List Zones"},
	}

	matched := filterOperations(operations, discoveryOptions{Search: "list zones"})

	if len(matched) != 1 || matched[0].ID != "listZones" {
		t.Fatalf("matched = %#v", matched)
	}
}

func TestResourceServerSearchRanksExactSummaryFirst(t *testing.T) {
	operations := []restish.OperationInspection{
		{ID: "zonesContentList", Command: []string{"zones", "content-list"}, Summary: "List content"},
		{ID: "listZones", Command: []string{"zone", "list"}, Summary: "List Zones"},
	}

	matched := filterOperations(operations, discoveryOptions{Search: "list zones"})

	if len(matched) != 2 || matched[0].ID != "listZones" {
		t.Fatalf("matched = %#v", matched)
	}
}

func TestResourceServerAllExplicitlyExpandsLargeInventory(t *testing.T) {
	server := catalog.ResourceServer{CommandName: "cloudflare", Scopes: make([]catalog.Scope, 252)}
	operations := makeOperations(80)

	overview := buildResourceServerOverview(server, nil, operations, discoveryOptions{All: true}, nil)

	if overview.Mode != overviewModeExpanded || len(overview.Scopes) != 252 || len(overview.Operations) != 80 || overview.Truncated {
		t.Fatalf("overview = %#v", overview)
	}
}

func TestOperationScopeSummaryIncludesOnlyScopesAndDeduplicates(t *testing.T) {
	operation := summarizeOperations([]restish.OperationInspection{{CredentialAlternatives: [][]restish.CredentialRequirementInspection{
		{{ID: "oauth2", Needs: []string{"agents:read"}}},
		{{ID: "anotherOAuth", Needs: []string{"agents:read"}}},
		{{ID: "bearerAuth"}},
		{{ID: "cookieAuth"}},
	}}}, "")[0]

	if got := operationScopeSummary(operation); got != "agents:read" {
		t.Fatalf("scope summary = %q", got)
	}
}

func TestOperationScopeSummaryIsEmptyWithoutScopes(t *testing.T) {
	operation := summarizeOperations([]restish.OperationInspection{{CredentialAlternatives: [][]restish.CredentialRequirementInspection{
		{{ID: "bearerAuth"}},
		{{ID: "cookieAuth"}},
	}}}, "")[0]

	if got := operationScopeSummary(operation); got != "" {
		t.Fatalf("scope summary = %q", got)
	}
}

func TestFilteredOverviewOmitsScopeLineWithoutScopes(t *testing.T) {
	var stdout bytes.Buffer
	app := &App{stdout: &stdout}
	overview := resourceServerOverview{
		ResourceServer: resourceServerSummary{CommandName: "example", Identifier: "example"},
		Mode:           overviewModeFiltered, MatchCount: 1,
		Operations: []operationSummary{{Command: []string{"things", "list"}, Method: "GET"}},
	}

	if err := app.printResourceServerOverview(overview); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "scopes:") {
		t.Fatalf("output contains an empty scope line:\n%s", stdout.String())
	}
}

func TestResourceServerOverviewAdvertisesNativeCommands(t *testing.T) {
	var stdout bytes.Buffer
	app := &App{stdout: &stdout}
	overview := resourceServerOverview{
		ResourceServer: resourceServerSummary{CommandName: "github", Identifier: "github", Name: "GitHub"},
		Mode:           overviewModeCompact,
		NativeCommands: []string{"git", "gh"},
	}

	if err := app.printResourceServerOverview(overview); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{
		"Native commands:",
		"realmroot exec github -- git <arguments>",
		"realmroot exec github -- gh <arguments>",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("output omitted %q:\n%s", expected, output)
		}
	}
}

func TestResourceServerOverviewAdvertisesAgentSkills(t *testing.T) {
	var stdout bytes.Buffer
	app := &App{stdout: &stdout}
	overview := resourceServerOverview{
		ResourceServer: resourceServerSummary{CommandName: "github", Identifier: "github", Name: "GitHub"},
		Mode:           overviewModeCompact,
		SkillIndexURL:  "https://api.github.example/.well-known/agent-skills/index.json",
		Skills: []agentSkillSummary{{
			Name: "github-workflow", Type: "archive", Description: "Operate repositories through Toolbox.",
			URL:            "https://api.github.example/.well-known/agent-skills/github-workflow.tar.gz",
			Digest:         "sha256:" + strings.Repeat("a", 64),
			InstallCommand: "npx skills add https://api.github.example --skill github-workflow --agent codex --global",
		}},
	}

	if err := app.printResourceServerOverview(overview); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{
		"Agent Skills (https://api.github.example/.well-known/agent-skills/index.json):",
		"github-workflow (archive) — Operate repositories through Toolbox.",
		"artifact: https://api.github.example/.well-known/agent-skills/github-workflow.tar.gz",
		"digest: sha256:" + strings.Repeat("a", 64),
		"install: npx skills add https://api.github.example --skill github-workflow --agent codex --global",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("output omitted %q:\n%s", expected, output)
		}
	}
}

func TestSummarizeAgentSkillsTargetsDetectedRuntime(t *testing.T) {
	index := catalog.AgentSkillsIndex{
		URL: "https://api.github.example/.well-known/agent-skills/index.json",
		Skills: []catalog.AgentSkill{{
			Name: "github-workflow", Type: "skill-md", Description: "Operate repositories.",
			URL:    "https://api.github.example/.well-known/agent-skills/github-workflow/SKILL.md",
			Digest: "sha256:" + strings.Repeat("a", 64),
		}},
	}

	skills, err := summarizeAgentSkills(index, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if got := skills[0].InstallCommand; got != "npx skills add https://api.github.example --skill github-workflow --agent claude-code --global" {
		t.Fatalf("install command = %q", got)
	}
	encoded, err := json.Marshal(skills)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"installCommand":"npx skills add https://api.github.example --skill github-workflow --agent claude-code --global"`) {
		t.Fatalf("skills JSON = %s", encoded)
	}
}

func TestSummarizeAgentSkillsLeavesUnsupportedRuntimeForInstallerDiscovery(t *testing.T) {
	index := catalog.AgentSkillsIndex{
		URL: "https://api.github.example/.well-known/agent-skills/index.json",
		Skills: []catalog.AgentSkill{{
			Name: "github-workflow", Type: "skill-md", Description: "Operate repositories.",
			URL:    "https://api.github.example/.well-known/agent-skills/github-workflow/SKILL.md",
			Digest: "sha256:" + strings.Repeat("a", 64),
		}},
	}

	skills, err := summarizeAgentSkills(index, "hermes")
	if err != nil {
		t.Fatal(err)
	}
	if got := skills[0].InstallCommand; got != "npx skills add https://api.github.example --skill github-workflow --global" {
		t.Fatalf("install command = %q", got)
	}
}

func TestResourceServerOverviewReportsAgentSkillDiscoveryError(t *testing.T) {
	var stdout bytes.Buffer
	app := &App{stdout: &stdout}
	overview := resourceServerOverview{
		ResourceServer: resourceServerSummary{CommandName: "github", Identifier: "github", Name: "GitHub"},
		Mode:           overviewModeCompact,
		SkillError:     "unsupported schema",
	}

	if err := app.printResourceServerOverview(overview); err != nil {
		t.Fatal(err)
	}
	if output := stdout.String(); !strings.Contains(output, "Agent Skills discovery error: unsupported schema") || !strings.Contains(output, "Discover operations:") {
		t.Fatalf("output = %q", output)
	}
}

func TestNativeToolSummaryListsExactCommandForms(t *testing.T) {
	var stdout bytes.Buffer
	app := &App{stdout: &stdout}
	if err := app.printNativeToolSummary(nativeToolSummary{
		ResourceServer: "cloudflare",
		Commands:       []string{"wrangler", "npx wrangler", "pnpm wrangler"},
	}); err != nil {
		t.Fatal(err)
	}
	output := stdout.String()
	for _, expected := range []string{
		"realmroot exec cloudflare -- wrangler <arguments>",
		"realmroot exec cloudflare -- npx wrangler <arguments>",
		"realmroot exec cloudflare -- pnpm wrangler <arguments>",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("output omitted %q:\n%s", expected, output)
		}
	}
}

func makeOperations(count int) []restish.OperationInspection {
	operations := make([]restish.OperationInspection, count)
	for index := range operations {
		operations[index] = restish.OperationInspection{
			ID: "operation", Command: []string{"workers", "list"}, Method: "GET", Path: "/workers",
		}
	}
	return operations
}

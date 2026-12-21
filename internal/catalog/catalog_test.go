package catalog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/realmroot/cli/internal/agent"
)

func TestResourceServerCommandName(t *testing.T) {
	tests := []struct {
		identifier, want string
		wantError        bool
	}{
		{identifier: "realmroot", want: "platform"},
		{identifier: "github", want: "github"},
		{identifier: "platform", wantError: true},
		{identifier: "get", wantError: true},
		{identifier: "sync", wantError: true},
	}
	for _, test := range tests {
		got, err := resourceServerCommandName(test.identifier)
		if (err != nil) != test.wantError {
			t.Fatalf("%s error = %v", test.identifier, err)
		}
		if got != test.want {
			t.Fatalf("%s command = %q, want %q", test.identifier, got, test.want)
		}
	}
}

func TestToolIntegrationsDistinguishesMissingCapability(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("content-type", "application/json")
		_, _ = response.Write([]byte(`{"openapi":"3.1.0"}`))
	}))
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ToolIntegrations(context.Background(), ResourceServer{CommandName: "wallet", ResourceURL: server.URL})
	if !errors.Is(err, ErrNoToolIntegrations) {
		t.Fatalf("error = %v", err)
	}
}

func TestToolIntegrationsReadsAndValidatesContextSelectors(t *testing.T) {
	// [spec: cli/native-tool-target-context]
	t.Parallel()
	for name, test := range map[string]struct {
		selector      string
		newContextURL string
		wantErr       bool
	}{
		"advertised": {selector: `,"contextSelector":{"target":"repository_owner","authorizationDetailField":"account_login"}`},
		"absent":     {},
		"incomplete": {selector: `,"contextSelector":{"target":"repository_owner"}`, wantErr: true},
		"new Context URL": {selector: `,"contextSelector":{"target":"repository_owner","authorizationDetailField":"account_login"},"newContextUrl":"https://github.com/apps/realmroot/installations/new"`,
			newContextURL: "https://github.com/apps/realmroot/installations/new"},
		"relative new Context URL":   {selector: `,"newContextUrl":"/installations/new"`, wantErr: true},
		"plain HTTP new Context URL": {selector: `,"newContextUrl":"http://github.com/apps/realmroot/installations/new"`, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.Header().Set("content-type", "application/json")
				_, _ = fmt.Fprintf(response, `{"toolIntegrations":[{"id":"gh","executables":["gh"],"protocol":"github-http"%s}]}`, test.selector)
			}))
			defer server.Close()
			service, err := agent.NewService(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			client, err := New(service, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			integrations, err := client.ToolIntegrations(context.Background(), ResourceServer{CommandName: "github", ResourceURL: server.URL})
			if test.wantErr {
				if err == nil {
					t.Fatal("incomplete Context selector was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			selector := integrations[0].ContextSelector
			if integrations[0].NewContextURL != test.newContextURL {
				t.Fatalf("new Context URL = %q", integrations[0].NewContextURL)
			}
			if test.selector == "" && selector != nil || test.selector != "" && (selector == nil || *selector != ContextSelector{Target: "repository_owner", AuthorizationDetailField: "account_login"}) {
				t.Fatalf("Context selector = %#v", selector)
			}
		})
	}
}

func TestToolIntegrationsTreatsNonJSONResourceAsMissingCapability(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("content-type", "text/html; charset=utf-8")
		_, _ = response.Write([]byte(`<html></html>`))
	}))
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ToolIntegrations(context.Background(), ResourceServer{CommandName: "platform", ResourceURL: server.URL})
	if !errors.Is(err, ErrNoToolIntegrations) {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentSkillsDiscoversAndValidatesIndex(t *testing.T) {
	// [spec: cli/resource-server-skills]
	t.Parallel()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/.well-known/agent-skills/index.json" {
			t.Fatalf("path = %q", request.URL.Path)
		}
		response.Header().Set("content-type", "application/json")
		_, _ = fmt.Fprintf(response, `{
			"$schema":"https://schemas.agentskills.io/discovery/0.2.0/schema.json",
			"skills":[{
				"name":"github-workflow",
				"type":"archive",
				"description":"Operate GitHub repositories through Realmroot Toolbox.",
				"url":"github-workflow.tar.gz",
				"digest":"sha256:%s"
			}]
		}`, strings.Repeat("a", 64))
	}))
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	index, err := client.AgentSkills(context.Background(), ResourceServer{CommandName: "github", ResourceURL: server.URL + "/api"})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 || index.URL != server.URL+"/.well-known/agent-skills/index.json" || len(index.Skills) != 1 {
		t.Fatalf("requests=%d index=%#v", requests, index)
	}
	wantURL := server.URL + "/.well-known/agent-skills/github-workflow.tar.gz"
	if index.Skills[0].URL != wantURL || index.Skills[0].Digest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("skill = %#v", index.Skills[0])
	}
}

func TestAgentSkillsDistinguishesMissingIndex(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.AgentSkills(context.Background(), ResourceServer{CommandName: "example", ResourceURL: server.URL})
	if !errors.Is(err, ErrNoAgentSkills) {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentSkillsTreatsNonJSONIndexAsMissing(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("content-type", "text/html; charset=utf-8")
		_, _ = response.Write([]byte(`<html></html>`))
	}))
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.AgentSkills(context.Background(), ResourceServer{CommandName: "example", ResourceURL: server.URL})
	if !errors.Is(err, ErrNoAgentSkills) {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentSkillsRejectsInvalidDigest(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("content-type", "application/json")
		_, _ = response.Write([]byte(`{
			"$schema":"https://schemas.agentskills.io/discovery/0.2.0/schema.json",
			"skills":[{"name":"example","type":"skill-md","description":"Example.","url":"SKILL.md","digest":"sha256:nope"}]
		}`))
	}))
	defer server.Close()
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.AgentSkills(context.Background(), ResourceServer{CommandName: "example", ResourceURL: server.URL})
	if err == nil || !strings.Contains(err.Error(), "invalid digest") {
		t.Fatalf("error = %v", err)
	}
}

func newAuthorizationDetailsTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	service, err := agent.NewService(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(service, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.authenticate = func(context.Context, *http.Request, []string) error { return nil }
	return client
}

func TestAuthorizationDetailsRetriesConcurrentProviderRefresh(t *testing.T) {
	// [spec: cli/context-resolution-retry]
	t.Parallel()
	requests := 0
	client := newAuthorizationDetailsTestClient(t, func(response http.ResponseWriter, request *http.Request) {
		requests++
		if request.Method != http.MethodGet || request.URL.Path != "/api/resource-servers/github/authorization-details" {
			t.Fatalf("request = %s %s", request.Method, request.URL.Path)
		}
		response.Header().Set("content-type", "application/json")
		if requests == 1 {
			response.Header().Set("retry-after", "1")
			response.WriteHeader(http.StatusServiceUnavailable)
			_, _ = response.Write([]byte(`{"error":"temporarily_unavailable","error_description":"Provider credential refresh is already in progress."}`))
			return
		}
		_, _ = response.Write([]byte(`{"items":[{"id":"ctx-1","name":"work","description":"Work account","authorizationDetail":{"type":"account","identifier":"work"},"accountAuthorizationStatus":"authorized","authorizedScopes":["repo:read"],"requestableScopes":["repo:write"],"metadata":{"owner":"work"}}],"pagination":{"page":1,"pageSize":100,"totalItems":1,"totalPages":1}}`))
	})

	details, err := client.AuthorizationDetails(context.Background(), ResourceServer{ID: "github", CommandName: "github"})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
	if len(details) != 1 || details[0].ID != "ctx-1" || details[0].Name != "work" ||
		details[0].AuthorizationDetail["identifier"] != "work" ||
		!sameStringSlice(details[0].AuthorizedScopes, []string{"repo:read"}) ||
		!sameStringSlice(details[0].RequestableScopes, []string{"repo:write"}) {
		t.Fatalf("details = %#v", details)
	}
}

func TestAuthorizationDetailsGivesUpAfterBoundedTemporaryUnavailableAttempts(t *testing.T) {
	// [spec: cli/context-resolution-retry]
	t.Parallel()
	requests := 0
	client := newAuthorizationDetailsTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		requests++
		response.Header().Set("content-type", "application/json")
		response.Header().Set("retry-after", "1")
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte(`{"error":"temporarily_unavailable","error_description":"Provider credential refresh is already in progress."}`))
	})

	_, err := client.AuthorizationDetails(context.Background(), ResourceServer{ID: "github", CommandName: "github"})
	if err == nil {
		t.Fatal("authorization details unexpectedly succeeded")
	}
	if requests != 3 {
		t.Fatalf("requests = %d, want 3", requests)
	}
	want := `list Resource Server authorization details: HTTP 503: {"error":"temporarily_unavailable","error_description":"Provider credential refresh is already in progress."}`
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestAuthorizationDetailsDoesNotRetryOtherErrors(t *testing.T) {
	// [spec: cli/context-resolution-retry]
	t.Parallel()
	for name, test := range map[string]struct {
		status int
		body   string
	}{
		"bad request":       {status: http.StatusBadRequest, body: `{"error":"invalid_request"}`},
		"forbidden":         {status: http.StatusForbidden, body: `{"error":{"code":"forbidden","message":"forbidden"}}`},
		"other unavailable": {status: http.StatusServiceUnavailable, body: `{"error":"unavailable"}`},
		"plain unavailable": {status: http.StatusServiceUnavailable, body: `unavailable`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requests := 0
			client := newAuthorizationDetailsTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
				requests++
				response.Header().Set("content-type", "application/json")
				response.Header().Set("retry-after", "1")
				response.WriteHeader(test.status)
				_, _ = response.Write([]byte(test.body))
			})

			_, err := client.AuthorizationDetails(context.Background(), ResourceServer{ID: "github", CommandName: "github"})
			if err == nil {
				t.Fatal("authorization details unexpectedly succeeded")
			}
			if requests != 1 {
				t.Fatalf("requests = %d, want 1", requests)
			}
			want := fmt.Sprintf("list Resource Server authorization details: HTTP %d: %s", test.status, test.body)
			if err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
		})
	}
}

func TestAuthorizationDetailsStopsWaitingWhenContextIsCancelled(t *testing.T) {
	// [spec: cli/context-resolution-retry]
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := 0
	client := newAuthorizationDetailsTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		requests++
		cancel()
		response.Header().Set("content-type", "application/json")
		response.Header().Set("retry-after", "1")
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte(`{"error":"temporarily_unavailable"}`))
	})

	_, err := client.AuthorizationDetails(ctx, ResourceServer{ID: "github", CommandName: "github"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1", requests)
	}
}

func sameStringSlice(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

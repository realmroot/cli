package agent

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestDescribesStoredDetailsKeepsAContextAnAuthorizationServerEnriched(t *testing.T) {
	// [spec: cli/enriched-context-credentials]
	stored := map[string]any{"type": "installation", "installation_id": "1", "scope": map[string]any{"org": "acme"}}
	enriched := map[string]any{"type": "installation", "installation_id": "1", "scope": map[string]any{"org": "acme"}, "identifier": "acme"}
	for name, test := range map[string]struct {
		current []map[string]any
		stored  []map[string]any
		want    bool
	}{
		"unchanged":          {[]map[string]any{stored}, []map[string]any{stored}, true},
		"enriched":           {[]map[string]any{enriched}, []map[string]any{stored}, true},
		"changed value":      {[]map[string]any{{"type": "installation", "installation_id": "2", "scope": map[string]any{"org": "acme"}}}, []map[string]any{stored}, false},
		"changed nested":     {[]map[string]any{{"type": "installation", "installation_id": "1", "scope": map[string]any{"org": "other"}}}, []map[string]any{stored}, false},
		"missing member":     {[]map[string]any{{"type": "installation", "scope": map[string]any{"org": "acme"}}}, []map[string]any{stored}, false},
		"fewer current":      {nil, []map[string]any{stored}, false},
		"stored is enriched": {[]map[string]any{stored}, []map[string]any{enriched}, false},
	} {
		if got := DescribesStoredDetails(test.current, test.stored); got != test.want {
			t.Errorf("%s: DescribesStoredDetails = %v, want %v", name, got, test.want)
		}
	}
}

func TestMatchStoredDetailsPrefersAnExactMatchAndRejectsAmbiguity(t *testing.T) {
	// [spec: cli/enriched-context-credentials]
	template := []map[string]any{{"type": "workspace"}}
	stored := []map[string]any{{"type": "workspace", "identifier": "workspace-1"}}
	if index := MatchStoredDetails(stored, [][]map[string]any{template, stored}); index != 1 {
		t.Fatalf("exact match index = %d", index)
	}
	enriched := []map[string]any{{"type": "workspace", "identifier": "workspace-1", "name": "One"}}
	if index := MatchStoredDetails(enriched, [][]map[string]any{template, stored}); index != -1 {
		t.Fatalf("ambiguous match index = %d", index)
	}
	if index := MatchStoredDetails(enriched, [][]map[string]any{stored}); index != 0 {
		t.Fatalf("enriched match index = %d", index)
	}
}

func TestBindingForAuthorizationContextBindsAStoredCredentialToItsEnrichedContext(t *testing.T) {
	// [spec: cli/enriched-context-credentials]
	service, resource := serviceWithCredentialSources(t, map[string]credentialSource{
		testCredentialSourceReference:   sourceWithScopes(t, "workspace-1", []string{"files:read"}),
		secondCredentialSourceReference: sourceWithScopes(t, "workspace-2", []string{"files:write"}),
	})
	enriched := []map[string]any{{"type": "workspace", "identifier": "workspace-2", "label": "Workspace 2"}}

	binding, _, err := service.BindingForAuthorizationContext(resource, enriched)
	if err != nil || binding.Reference != secondCredentialSourceReference {
		t.Fatalf("binding = %#v, %v", binding, err)
	}
	if binding, err := service.BindingForAuthorizationContextAllAuthority(resource, enriched); err != nil || binding.Reference != secondCredentialSourceReference {
		t.Fatalf("all-authority binding = %#v, %v", binding, err)
	}
	if binding, err := service.BindingForAuthorizationContextScopeAlternatives(resource, enriched, [][]string{{"files:write"}}); err != nil || binding.Reference != secondCredentialSourceReference {
		t.Fatalf("scope binding = %#v, %v", binding, err)
	}
	changed := []map[string]any{{"type": "workspace", "identifier": "workspace-3", "label": "Workspace 2"}}
	if _, _, err := service.BindingForAuthorizationContext(resource, changed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed Context binding error = %v", err)
	}
}

func TestCredentialOfferForAnEnrichedContextReplacesItsStoredSource(t *testing.T) {
	// [spec: cli/enriched-context-credentials]
	existing := testCredential(t, "", time.Time{})
	states := newCredentialState(t, existing)
	enriched := existing
	enriched.AuthorizationDetails = []map[string]any{{"type": "workspace", "identifier": "workspace-1", "label": "Workspace 1"}}
	enriched.CredentialEndpoint = "https://auth.example.com/api/access-requests/enriched/credentials"
	representation := completedInteractionWithOffer(enriched)
	resource, err := decodeHookBody[interactiveResponse](representation)
	if err != nil {
		t.Fatal(err)
	}

	_, err = acceptCredentialOffer(resource, *resource.CredentialOffer, "https://auth.example.com", states,
		func() (string, error) { return "", errors.New("an enriched Context must reuse its credential source") })
	if err != nil {
		t.Fatal(err)
	}
	source := states.state.CredentialSources[testCredentialSourceReference]
	if len(states.state.CredentialSources) != 1 || source.Credential == nil ||
		source.Credential.CredentialEndpoint != enriched.CredentialEndpoint ||
		!sameAuthorizationDetails(source.AuthorizationDetails, enriched.AuthorizationDetails) {
		t.Fatalf("credential sources = %#v", states.state.CredentialSources)
	}
	if err := validateAgentStateCredentials(states.state); err != nil {
		t.Fatalf("state after enriched offer is invalid: %v", err)
	}
}

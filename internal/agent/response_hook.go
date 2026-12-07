package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/saltbo/restish/v2/plugin"
)

const (
	interactiveResourceProfile = "https://realmroot.dev/profiles/interactive-resource"
	agentEnrollmentProfile     = "https://realmroot.dev/profiles/agent-enrollment"
)

type responseStateStore interface {
	stateStore
	agentStateFinder
}

type enrollmentResponse struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

type interactiveResponse struct {
	ID          string   `json:"id"`
	AgentID     string   `json:"agentId"`
	Status      string   `json:"status"`
	Scopes      []string `json:"scopes"`
	Interaction struct {
		Type      string     `json:"type"`
		Status    string     `json:"status"`
		URL       string     `json:"url"`
		ExpiresAt *time.Time `json:"expiresAt"`
	} `json:"interaction"`
	Links struct {
		Self string `json:"self"`
	} `json:"links"`
	CredentialOffer *credentialOffer `json:"credentialOffer"`
}

type credentialOffer struct {
	Type                 string           `json:"type"`
	ResourceIndicator    string           `json:"resourceIndicator"`
	AuthorizationDetails []map[string]any `json:"authorizationDetails"`
	Scopes               []string         `json:"scopes"`
	Endpoint             string           `json:"endpoint"`
	Proof                struct {
		Algorithm string `json:"algorithm"`
		Method    string `json:"method"`
		URI       string `json:"uri"`
	} `json:"proof"`
}

func handleProfiledResponse(
	input plugin.ResponseMiddlewareInput,
	opener browserOpener,
	states responseStateStore,
	client httpDoer,
	references credentialSourceReferenceGenerator,
) (plugin.ResponseMiddlewareOutput, error) {
	if input.Response.Status < 200 || input.Response.Status >= 300 {
		return plugin.ResponseMiddlewareOutput{}, nil
	}
	if hasProfile(input.Response.Headers, agentEnrollmentProfile) {
		return completeProfiledAgentEnrollment(input, states, client)
	}
	if !hasProfile(input.Response.Headers, interactiveResourceProfile) {
		return plugin.ResponseMiddlewareOutput{}, nil
	}
	representation, err := decodeHookBody[map[string]any](input.Response.Body)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("decode interactive Resource representation: %w", err)
	}
	body, err := decodeHookBody[interactiveResponse](representation)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("decode interactive Resource response: %w", err)
	}
	requestURL, err := url.Parse(input.Request.URI)
	if err != nil || requestURL.Scheme == "" || requestURL.Host == "" {
		return plugin.ResponseMiddlewareOutput{}, errors.New("interactive Resource request URL is invalid")
	}
	origin := requestURL.Scheme + "://" + requestURL.Host
	return handleInteractiveResource(
		context.Background(),
		body,
		representation,
		retryAfter(input.Response.Headers),
		origin,
		opener,
		states,
		client,
		references,
	)
}

func completeProfiledAgentEnrollment(
	input plugin.ResponseMiddlewareInput,
	states responseStateStore,
	client httpDoer,
) (plugin.ResponseMiddlewareOutput, error) {
	enrollment, err := decodeHookBody[enrollmentResponse](input.Response.Body)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("decode Agent enrollment response: %w", err)
	}
	if enrollment.Kind != "new_identity" || enrollment.Status != "approved" {
		return plugin.ResponseMiddlewareOutput{}, nil
	}
	requestURL, err := url.Parse(input.Request.URI)
	if err != nil || requestURL.Scheme == "" || requestURL.Host == "" {
		return plugin.ResponseMiddlewareOutput{}, errors.New("Agent enrollment request URL is invalid")
	}
	origin := requestURL.Scheme + "://" + requestURL.Host
	configuration, err := resolveAgentConfiguration(context.Background(), client, configurationCache(states), origin)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, err
	}
	runtime, err := agentRuntime()
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, err
	}
	target := agentTarget{
		Runtime: runtime, Origin: origin, Issuer: configuration.AgentIdentityIssuer,
	}
	state, err := loadAgentRegistration(states, target)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, err
	}
	if err := completeAgentEnrollment(context.Background(), states, client, target, state, configuration); err != nil {
		return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("complete Realmroot Agent enrollment: %w", err)
	}
	return plugin.ResponseMiddlewareOutput{}, nil
}

func handleInteractiveResource(
	ctx context.Context,
	resource interactiveResponse,
	representation map[string]any,
	interval time.Duration,
	origin string,
	opener browserOpener,
	states agentStateFinder,
	client httpDoer,
	references credentialSourceReferenceGenerator,
) (plugin.ResponseMiddlewareOutput, error) {
	if resource.AgentID == "" || resource.Links.Self == "" || resource.Interaction.Type != "user-approval" {
		return plugin.ResponseMiddlewareOutput{}, errors.New("interactive Resource is missing its Agent, self link, or interaction type")
	}
	if !sameOrigin(resource.Links.Self, origin) {
		return plugin.ResponseMiddlewareOutput{}, errors.New("interactive Resource self link must use the discovered issuer origin")
	}
	state, err := stateForInteractiveResource(states, origin, resource.AgentID)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, err
	}
	for {
		switch resource.Interaction.Status {
		case "completed":
			if resource.CredentialOffer != nil {
				return acceptCredentialOffer(resource, *resource.CredentialOffer, origin, states, references)
			}
			return plugin.ResponseMiddlewareOutput{Response: &plugin.HookResponseUpdate{Body: representation}}, nil
		case "denied", "expired", "failed":
			return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("controller interaction %s", resource.Interaction.Status)
		case "pending":
		default:
			return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("interactive Resource returned unsupported status %q", resource.Interaction.Status)
		}
		if resource.Interaction.URL == "" || resource.Interaction.ExpiresAt == nil {
			return plugin.ResponseMiddlewareOutput{}, errors.New("pending interactive Resource is missing approval URL or expiry")
		}
		if !sameOrigin(resource.Interaction.URL, origin) {
			return plugin.ResponseMiddlewareOutput{}, errors.New("interactive Resource approval URL must use the discovered issuer origin")
		}
		if err := opener.Open(resource.Interaction.URL); err != nil {
			return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("open controller interaction: %w", err)
		}
		for time.Now().Before(*resource.Interaction.ExpiresAt) {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return plugin.ResponseMiddlewareOutput{}, ctx.Err()
			case <-timer.C:
			}
			var polledRepresentation map[string]any
			protocol, err := usableProtocolCredential(ctx, client, configurationCache(states), state)
			if err != nil {
				return plugin.ResponseMiddlewareOutput{}, err
			}
			proof, err := signDPoPProof(protocol.PrivateKey, http.MethodGet, resource.Links.Self, protocol.AccessToken, time.Now())
			if err != nil {
				return plugin.ResponseMiddlewareOutput{}, err
			}
			if err := requestJSONHeaders(
				ctx,
				client,
				http.MethodGet,
				resource.Links.Self,
				map[string]string{
					"Authorization": "DPoP " + protocol.AccessToken,
					"DPoP":          proof,
				},
				nil,
				&polledRepresentation,
			); err != nil {
				return plugin.ResponseMiddlewareOutput{}, err
			}
			polledResource, err := decodeHookBody[interactiveResponse](polledRepresentation)
			if err != nil {
				return plugin.ResponseMiddlewareOutput{}, fmt.Errorf("decode polled interactive Resource: %w", err)
			}
			resource = polledResource
			representation = polledRepresentation
			if resource.Interaction.Status != "pending" {
				break
			}
		}
		if resource.Interaction.Status == "pending" {
			return plugin.ResponseMiddlewareOutput{}, errors.New("controller interaction expired; invoke the request again")
		}
	}
}

func acceptCredentialOffer(
	resource interactiveResponse,
	offer credentialOffer,
	origin string,
	states agentStateFinder,
	references credentialSourceReferenceGenerator,
) (plugin.ResponseMiddlewareOutput, error) {
	output, _, err := acceptCredentialOfferWithReference(resource, offer, origin, states, references)
	return output, err
}

func acceptCredentialOfferWithReference(
	resource interactiveResponse,
	offer credentialOffer,
	origin string,
	states agentStateFinder,
	references credentialSourceReferenceGenerator,
) (plugin.ResponseMiddlewareOutput, string, error) {
	if offer.Type != "dpop" {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Resource credential offer type must be dpop")
	}
	if offer.Proof.Algorithm != "ES256" || offer.Proof.Method != http.MethodPost || offer.Proof.URI == "" {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Resource credential offer proof is invalid")
	}
	if offer.ResourceIndicator == "" {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Resource credential offer resource indicator is required")
	}
	if len(offer.Scopes) == 0 {
		return plugin.ResponseMiddlewareOutput{}, "", fmt.Errorf(
			"Resource credential offer scopes are required (access request scopes: %q)",
			resource.Scopes,
		)
	}
	if offer.Endpoint == "" {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Resource credential offer endpoint is required")
	}
	if !sameOrigin(offer.Endpoint, origin) {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Resource credential endpoint must use the discovered issuer origin")
	}
	store, ok := states.(resourceAccessStateStore)
	if !ok {
		return plugin.ResponseMiddlewareOutput{}, "", errors.New("Agent state store cannot persist Resource credentials")
	}
	runtime, err := agentRuntime()
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, "", err
	}
	reference, err := store.FindReferenceByOriginIdentityRuntime(origin, resource.AgentID, runtime)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, "", err
	}
	authorizationDetails := append([]map[string]any{}, offer.AuthorizationDetails...)
	credential := dpopCredential{
		ResourceIndicator:    offer.ResourceIndicator,
		AuthorizationDetails: authorizationDetails,
		CredentialEndpoint:   offer.Endpoint,
		ProofTarget:          offer.Proof.URI,
		Scopes:               append([]string(nil), offer.Scopes...),
	}
	if reference.state.CredentialSources == nil {
		reference.state.CredentialSources = make(map[string]credentialSource)
	}
	credentialSourceReference, err := sourceReferenceForOffer(reference.state.CredentialSources, credential)
	if err != nil {
		return plugin.ResponseMiddlewareOutput{}, "", err
	}
	if credentialSourceReference == "" {
		credentialSourceReference, err = references()
		if err != nil {
			return plugin.ResponseMiddlewareOutput{}, "", err
		}
		if !isCredentialSourceReference(credentialSourceReference) {
			return plugin.ResponseMiddlewareOutput{}, "", errors.New("generated credential source reference is invalid")
		}
		if _, exists := reference.state.CredentialSources[credentialSourceReference]; exists {
			return plugin.ResponseMiddlewareOutput{}, "", errors.New("generated credential source reference already exists")
		}
		reference.state.CredentialSources[credentialSourceReference] = credentialSource{
			ResourceIndicator:    credential.ResourceIndicator,
			AuthorizationDetails: append([]map[string]any{}, credential.AuthorizationDetails...),
			Credential:           &credential,
		}
	} else {
		source := reference.state.CredentialSources[credentialSourceReference]
		source.AuthorizationDetails = append([]map[string]any{}, credential.AuthorizationDetails...)
		source.Credential = &credential
		reference.state.CredentialSources[credentialSourceReference] = source
	}
	if err := store.UpdateStateReference(reference); err != nil {
		return plugin.ResponseMiddlewareOutput{}, "", err
	}
	return plugin.ResponseMiddlewareOutput{Response: &plugin.HookResponseUpdate{Body: map[string]any{
		"status":               "ready",
		"resourceIndicator":    credential.ResourceIndicator,
		"authorizationDetails": credential.AuthorizationDetails,
		"scopes":               offer.Scopes,
	}}}, credentialSourceReference, nil
}

// sourceReferenceForOffer finds the credential source an offer replaces: the one
// whose stored authorization details the offered details describe, so an offer for
// an enriched Context updates its source instead of adding a second one.
func sourceReferenceForOffer(sources map[string]credentialSource, credential dpopCredential) (string, error) {
	references := make([]string, 0, len(sources))
	for reference, source := range sources {
		if source.ResourceIndicator == credential.ResourceIndicator {
			references = append(references, reference)
		}
	}
	sort.Strings(references)
	stored := make([][]map[string]any, 0, len(references))
	for _, reference := range references {
		stored = append(stored, sources[reference].AuthorizationDetails)
	}
	if index := MatchStoredDetails(credential.AuthorizationDetails, stored); index >= 0 {
		return references[index], nil
	}
	for _, details := range stored {
		if DescribesStoredDetails(credential.AuthorizationDetails, details) {
			return "", errors.New("multiple credential sources exist for the same Resource")
		}
	}
	return "", nil
}

func stateForInteractiveResource(states agentStateFinder, origin string, agentID string) (agentState, error) {
	if finder, ok := states.(resourceStateFinder); ok {
		state, err := finder.FindByOriginAndIdentityID(origin, agentID)
		if err == nil {
			return state, nil
		}
	}
	return states.FindByOriginAndAgentID(origin, agentID)
}

func hasProfile(headers map[string][]string, expected string) bool {
	for name, values := range headers {
		if !strings.EqualFold(name, "Link") {
			continue
		}
		for _, value := range values {
			if strings.Contains(value, "<"+expected+">") && strings.Contains(value, `rel="profile"`) {
				return true
			}
		}
	}
	return false
}

func retryAfter(headers map[string][]string) time.Duration {
	for name, values := range headers {
		if strings.EqualFold(name, "Retry-After") && len(values) > 0 {
			seconds, err := strconv.Atoi(values[0])
			if err == nil && seconds > 0 && seconds <= 60 {
				return time.Duration(seconds) * time.Second
			}
		}
	}
	return 2 * time.Second
}

func decodeHookBody[T any](body any) (T, error) {
	var output T
	encoded, err := json.Marshal(body)
	if err != nil {
		return output, err
	}
	if err := json.Unmarshal(encoded, &output); err != nil {
		return output, err
	}
	return output, nil
}

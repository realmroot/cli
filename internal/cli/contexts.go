package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/realmroot/cli/internal/agent"
	"github.com/realmroot/cli/internal/catalog"
)

type contextSummary struct {
	ID                         string            `json:"id,omitempty"`
	Name                       string            `json:"name"`
	Description                string            `json:"description,omitempty"`
	Metadata                   map[string]string `json:"metadata,omitempty"`
	AccountAuthorizationStatus string            `json:"accountAuthorizationStatus"`
	AuthorizedScopes           []string          `json:"authorizedScopes,omitempty"`
	RequestableScopes          []string          `json:"requestableScopes,omitempty"`
	Current                    bool              `json:"current"`
}

type contextListItem struct {
	Type                       string   `json:"type"`
	AuthorizedScopes           []string `json:"authorizedScopes"`
	RequestableScopes          []string `json:"requestableScopes"`
	UnavailableScopes          []string `json:"unavailableScopes"`
	ID                         string   `json:"id,omitempty"`
	Name                       string   `json:"name"`
	AccountAuthorizationStatus string   `json:"accountAuthorizationStatus"`
	Current                    bool     `json:"current"`
}

type contextResult struct {
	ResourceServer string            `json:"resourceServer"`
	Contexts       []contextListItem `json:"contexts"`
}

type contextSelectionResult struct {
	ResourceServer string `json:"resourceServer"`
	ContextID      string `json:"contextId,omitempty"`
	Name           string `json:"name,omitempty"`
	Current        bool   `json:"current"`
}

type contextUnavailableError struct{ id string }

func (e contextUnavailableError) Error() string {
	return fmt.Sprintf("Context ID %q is not available", e.id)
}

func listContexts(details []catalog.AuthorizationDetail, selected []map[string]any, scopes ...catalog.Scope) []contextListItem {
	result := make([]contextListItem, 0, len(details))
	current := selectedContextIndex(details, selected)
	for index, detail := range details {
		kind := "resource"
		if detail.AuthorizationDetail["type"] == "realmroot_authority" {
			kind, _ = detail.AuthorizationDetail["authority"].(string)
		}
		unavailable := []string{}
		for _, scope := range scopes {
			if !slices.Contains(detail.AuthorizedScopes, scope.Value) && !slices.Contains(detail.RequestableScopes, scope.Value) {
				unavailable = append(unavailable, scope.Value)
			}
		}
		result = append(result, contextListItem{
			Type: kind, AuthorizedScopes: append([]string{}, detail.AuthorizedScopes...), RequestableScopes: append([]string{}, detail.RequestableScopes...), UnavailableScopes: unavailable,
			ID: detail.ID, Name: detail.Name, AccountAuthorizationStatus: detail.AccountAuthorizationStatus,
			Current: index == current,
		})
	}
	return result
}

func summarizeContexts(details []catalog.AuthorizationDetail, selected []map[string]any) []contextSummary {
	result := make([]contextSummary, 0, len(details))
	current := selectedContextIndex(details, selected)
	for index, detail := range details {
		result = append(result, contextSummary{
			ID: detail.ID, Name: detail.Name, Description: detail.Description, Metadata: detail.Metadata,
			AccountAuthorizationStatus: detail.AccountAuthorizationStatus,
			AuthorizedScopes:           append([]string(nil), detail.AuthorizedScopes...),
			RequestableScopes:          append([]string(nil), detail.RequestableScopes...),
			Current:                    index == current,
		})
	}
	return result
}

func (a *App) contextCommand(ctx context.Context, service *agent.Service, client *catalog.Client, serverName string, args []string) error {
	server, err := client.Find(ctx, serverName)
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "clear" {
		if err := service.ClearContext(server.ResourceURL); err != nil {
			return err
		}
		result := contextSelectionResult{ResourceServer: server.CommandName, Current: false}
		if a.json {
			return a.printJSON(result)
		}
		fmt.Fprintf(a.stdout, "Cleared the current Context for %s.\n", result.ResourceServer)
		return nil
	}
	details, err := client.AuthorizationDetails(ctx, server)
	if err != nil {
		return err
	}
	selected, selectedErr := service.SelectedContext(server.ResourceURL)
	if selectedErr != nil && !errors.Is(selectedErr, os.ErrNotExist) {
		return selectedErr
	}
	if len(args) == 0 {
		return a.printContexts(contextResult{ResourceServer: server.CommandName, Contexts: listContexts(details, selected, server.Scopes...)})
	}
	if len(args) != 2 || (args[0] != "show" && args[0] != "use") {
		return fmt.Errorf("usage: realmroot toolbox %s context [show|use] <context-id> | clear", server.CommandName)
	}
	detail, err := contextBySelector(details, args[1])
	if err != nil {
		return err
	}
	if args[0] == "use" {
		if err := service.StoreContext(server.ResourceURL, []map[string]any{detail.AuthorizationDetail}); err != nil {
			return err
		}
		result := contextSelectionResult{ResourceServer: server.CommandName, ContextID: detail.ID, Name: detail.Name, Current: true}
		if a.json {
			return a.printJSON(result)
		}
		fmt.Fprintf(a.stdout, "Current Context for %s: %s (%s)\n", result.ResourceServer, result.Name, result.ContextID)
		return nil
	}
	summary := summarizeContexts([]catalog.AuthorizationDetail{detail}, selected)[0]
	if a.json {
		return a.printJSON(summary)
	}
	return a.printContext(server.CommandName, summary)
}

func (a *App) resolveContext(service *agent.Service, server catalog.ResourceServer, details []catalog.AuthorizationDetail, contextID string) ([]map[string]any, error) {
	if contextID != "" {
		detail, err := contextBySelector(details, contextID)
		if err != nil {
			var unavailable contextUnavailableError
			if errors.As(err, &unavailable) {
				return nil, fmt.Errorf("%w; connect or update it in Realmroot Connections: %s/connections", err, service.Origin())
			}
			return nil, err
		}
		return []map[string]any{detail.AuthorizationDetail}, nil
	}
	selected, err := service.SelectedContext(server.ResourceURL)
	if err == nil {
		if index := selectedContextIndex(details, selected); index >= 0 {
			return []map[string]any{details[index].AuthorizationDetail}, nil
		}
		if len(details) == 0 {
			if err := service.ClearContext(server.ResourceURL); err != nil {
				return nil, err
			}
			return disconnectedAuthorizationDetails(server), nil
		}
		return nil, fmt.Errorf("the selected %s Context is no longer available; run `realmroot toolbox %s context`", server.CommandName, server.CommandName)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	switch len(details) {
	case 0:
		return disconnectedAuthorizationDetails(server), nil
	case 1:
		return []map[string]any{details[0].AuthorizationDetail}, nil
	default:
		return nil, fmt.Errorf("Resource Server %q has multiple Contexts; select one with `realmroot toolbox %s context use <context-id>` or pass --context <context-id>", server.CommandName, server.CommandName)
	}
}

// resolveRequestContext resolves the Context of an access request. A Context the
// catalog does not publish yet is sent as an RFC 9396 "identifier" of the Resource
// Server's authorization detail type, so the controller approval can connect it.
func (a *App) resolveRequestContext(service *agent.Service, server catalog.ResourceServer, details []catalog.AuthorizationDetail, contextID string) ([]map[string]any, error) {
	selected, err := a.resolveContext(service, server, details, contextID)
	var unavailable contextUnavailableError
	if !errors.As(err, &unavailable) {
		return selected, err
	}
	detail, ok := contextHint(server, contextID)
	if !ok {
		return nil, err
	}
	return []map[string]any{detail}, nil
}

// contextHint names a Context by its RFC 9396 "identifier" when the Resource Server
// advertises exactly one authorization detail type.
func contextHint(server catalog.ResourceServer, identifier string) (map[string]any, bool) {
	if len(server.AuthorizationDetails) != 1 {
		return nil, false
	}
	typeName, ok := server.AuthorizationDetails[0]["type"].(string)
	if !ok || typeName == "" {
		return nil, false
	}
	return map[string]any{"type": typeName, "identifier": identifier}, true
}

func disconnectedAuthorizationDetails(server catalog.ResourceServer) []map[string]any {
	if server.ConnectionStatus != "not_connected" {
		return nil
	}
	return server.AuthorizationDetails
}

func contextBySelector(details []catalog.AuthorizationDetail, selector string) (catalog.AuthorizationDetail, error) {
	for _, detail := range details {
		if detail.ID != "" && detail.ID == selector {
			return detail, nil
		}
	}
	var legacyMatches []catalog.AuthorizationDetail
	for _, detail := range details {
		if detail.ID == "" && strings.EqualFold(detail.Name, selector) {
			legacyMatches = append(legacyMatches, detail)
		}
	}
	if len(legacyMatches) == 1 {
		return legacyMatches[0], nil
	}
	if len(legacyMatches) > 1 {
		return catalog.AuthorizationDetail{}, fmt.Errorf("legacy Context name %q is ambiguous", selector)
	}
	return catalog.AuthorizationDetail{}, contextUnavailableError{id: selector}
}

// selectedContextIndex returns the index of the catalog Context that the stored
// selection describes, or -1. The catalog detail may carry members the selection
// was stored without.
func selectedContextIndex(details []catalog.AuthorizationDetail, selected []map[string]any) int {
	if len(selected) != 1 {
		return -1
	}
	current := make([][]map[string]any, 0, len(details))
	for _, detail := range details {
		current = append(current, []map[string]any{detail.AuthorizationDetail})
	}
	return agent.MatchCurrentDetails(current, selected)
}

func (a *App) printContexts(result contextResult) error {
	if a.json {
		return a.printJSON(result)
	}
	if len(result.Contexts) == 0 {
		fmt.Fprintf(a.stdout, "Resource Server %q does not define Contexts.\n", result.ResourceServer)
		return nil
	}
	w := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CURRENT\tID\tNAME\tTYPE\tACCOUNT\tAGENT GRANTED\tREQUESTABLE\tNOT CURRENTLY REQUESTABLE")
	for _, item := range result.Contexts {
		current := ""
		if item.Current {
			current = "*"
		}
		id := item.ID
		if id == "" {
			id = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", current, id, item.Name, item.Type, item.AccountAuthorizationStatus, scopeNames(item.AuthorizedScopes), scopeNames(item.RequestableScopes), scopeNames(item.UnavailableScopes))
	}
	return w.Flush()
}

func (a *App) printContext(resourceServer string, item contextSummary) error {
	fmt.Fprintf(a.stdout, "Context: %s\n", item.Name)
	if item.ID != "" {
		fmt.Fprintf(a.stdout, "Context ID: %s\n", item.ID)
	}
	fmt.Fprintf(a.stdout, "Resource Server: %s\nAccount: %s\n", resourceServer, item.AccountAuthorizationStatus)
	if item.Description != "" {
		fmt.Fprintf(a.stdout, "Description: %s\n", item.Description)
	}
	metadataNames := make([]string, 0, len(item.Metadata))
	for name := range item.Metadata {
		metadataNames = append(metadataNames, name)
	}
	sort.Strings(metadataNames)
	for _, name := range metadataNames {
		value := item.Metadata[name]
		fmt.Fprintf(a.stdout, "%s: %s\n", name, value)
	}
	if len(item.AuthorizedScopes) > 0 {
		fmt.Fprintf(a.stdout, "Authorized scopes: %s\n", strings.Join(item.AuthorizedScopes, ", "))
	}
	if len(item.RequestableScopes) > 0 {
		fmt.Fprintf(a.stdout, "Requestable scopes: %s\n", strings.Join(item.RequestableScopes, ", "))
	}
	if item.Current {
		fmt.Fprintln(a.stdout, "Current: yes")
	}
	return nil
}

func scopeNames(scopes []string) string {
	if len(scopes) == 0 {
		return "-"
	}
	return strings.Join(scopes, ", ")
}

// resolveExecContext selects the Context for a native command. Without --context, a
// command whose target the integration's Context selector can match runs in the
// Context that covers that target; any other command uses the default Context.
func (a *App) resolveExecContext(service *agent.Service, server catalog.ResourceServer, details []catalog.AuthorizationDetail, contextID string, integration *catalog.ToolIntegration, target string) ([]map[string]any, error) {
	if contextID != "" || integration == nil || target == "" || len(details) == 0 {
		return a.resolveContext(service, server, details, contextID)
	}
	selector := integration.ContextSelector
	targetName := strings.ReplaceAll(selector.Target, "_", " ")
	var matches []catalog.AuthorizationDetail
	for _, detail := range details {
		if value, ok := detail.AuthorizationDetail[selector.AuthorizationDetailField].(string); ok && strings.EqualFold(value, target) {
			matches = append(matches, detail)
		}
	}
	switch len(matches) {
	case 0:
		if _, ok := contextHint(server, target); ok {
			return nil, fmt.Errorf("no %s Context covers %s %q; request access in it with `realmroot agent request --resource-server %s --context %s --scope <scope> --reason <reason>`, which asks the controller to connect it in one approval, or choose another Context with --context <context-id> (list them with `realmroot toolbox %s context`)",
				server.CommandName, targetName, target, server.CommandName, target, server.CommandName)
		}
		if integration.NewContextURL != "" {
			return nil, fmt.Errorf("no %s Context covers %s %q; ask the controller to add it at %s, then run the command again, or choose another Context with --context <context-id> (list them with `realmroot toolbox %s context`)",
				server.CommandName, targetName, target, integration.NewContextURL, server.CommandName)
		}
		return nil, fmt.Errorf("no %s Context covers %s %q; connect it in Realmroot Connections: %s/connections, or choose another Context with --context <context-id> (list them with `realmroot toolbox %s context`)",
			server.CommandName, targetName, target, service.Origin(), server.CommandName)
	case 1:
		match := matches[0]
		if len(match.AuthorizedScopes) == 0 {
			return nil, fmt.Errorf("the %s Context %q covers %s %q, but the Agent has no authority in it; request it with `realmroot agent request --resource-server %s --context %s --scope <scope>`",
				server.CommandName, match.Name, targetName, target, server.CommandName, contextSelectorValue(match))
		}
		return []map[string]any{match.AuthorizationDetail}, nil
	default:
		if selected, err := service.SelectedContext(server.ResourceURL); err == nil {
			if index := selectedContextIndex(matches, selected); index >= 0 {
				return []map[string]any{matches[index].AuthorizationDetail}, nil
			}
		}
		return nil, fmt.Errorf("several %s Contexts cover %s %q; choose one with --context <context-id> (list them with `realmroot toolbox %s context`)",
			server.CommandName, targetName, target, server.CommandName)
	}
}

func contextSelectorValue(detail catalog.AuthorizationDetail) string {
	if detail.ID != "" {
		return detail.ID
	}
	return detail.Name
}

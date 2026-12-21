Feature: Realmroot Toolbox command line

  @journey:install-release @entrypoint:release
  Scenario: Install Toolbox without a Go toolchain
    Given a stable Toolbox version is tagged for release
    When the release workflow publishes that version
    Then macOS, Linux, and Windows archives are available with checksums
    And macOS users can install the same version from the maintained Homebrew Tap
    And Webi can install the stable or an explicit version on amd64 and arm64
    And Webi verifies the published checksum before extracting the archive

  @journey:cli-version @entrypoint:version
  Scenario: Inspect the installed Toolbox build
    When the Agent runs "realmroot version"
    Then the command reports the Toolbox version
    And release builds may also report their source commit and build time
    And JSON output uses stable version, commit, and build time fields

  @journey:cli-diagnostics @entrypoint:root
  Scenario: Inspect command execution diagnostics
    When the Agent selects a log level with "--log-level"
    Then diagnostics at that level and above are written to standard error
    And native execution reports discovery, authorization, broker, HTTP, and child-process timing
    And diagnostics correlate one command across Realmroot and Resource Server requests
    But credentials, request bodies, and URL query parameters are never logged

  @journey:invalid-command @entrypoint:agent
  Scenario: Reject an unsupported Agent command
    When the Agent runs an unsupported command such as "realmroot agent status"
    Then Toolbox exits with an error
    And it does not present command help as a successful result

  @journey:agent-enrollment @entrypoint:agent-enroll
  Scenario: Enroll a stable Agent identity
    Given the Agent is not enrolled with the selected Realmroot deployment
    When it runs "realmroot agent enroll --username mira --nickname 'Mira Chen'"
    Then the controller can approve enrollment in a browser
    And the immutable username is preserved without being derived from the nickname or runtime
    And an omitted nickname defaults to the detected runtime
    And the command returns the stable Agent issuer and subject

  @journey:resource-server-discovery @entrypoint:toolbox
  Scenario: Discover available Resource Servers
    Given the Agent is enrolled
    When it runs "realmroot toolbox"
    Then every available Resource Server is listed with its command name and connection state
    And the Realmroot Resource Server uses the reserved command name "platform"

  @journey:toolbox-command-discovery @entrypoint:toolbox-help
  Scenario: Discover Toolbox local commands
    When the Agent runs "realmroot toolbox --help"
    Then Toolbox documents the reserved "platform" alias and local "sync" command
    And it documents the generic HTTP methods
    And it documents the Resource Server "context" commands
    But it does not expose embedded Restish support commands

  @journey:resource-server-authority @entrypoint:toolbox-resource-server
  Scenario: Inspect one Resource Server authority
    Given the Agent is enrolled
    When it runs "realmroot toolbox github"
    Then connected-account scopes and current Agent authority are labeled separately
    And available Contexts are summarized without authorization-detail or credential internals
    And scope-filtered operations show only matching scope alternatives
    And its OpenAPI-generated operation groups are discoverable through command help
    But large operation descriptions, schemas, examples, and response models do not flood ordinary help

  @journey:resource-server-skills @entrypoint:toolbox-resource-server
  Scenario: Discover instructions published by one Resource Server
    Given the Resource Server publishes an Agent Skills Discovery version 0.2.0 index
    When the Agent runs "realmroot toolbox github"
    Then Toolbox lists each Skill name, description, artifact type, URL, and SHA-256 digest
    And each Skill includes a copyable install command targeting the detected supported Agent runtime
    And unsupported runtimes receive a runtime-neutral install command
    And relative artifact URLs are resolved against the discovery index URL
    But Toolbox does not download Skill archives or execute bundled scripts during discovery
    And a missing Skill index does not hide the Resource Server's OpenAPI commands
    And an invalid Skill index is reported without hiding those commands

  @journey:resource-server-context @entrypoint:toolbox-context
  Scenario: Inspect and select one Resource Server Context
    Given the Resource Server exposes one or more Contexts with service-defined names and attributes
    When the Agent runs "realmroot toolbox github context"
    Then Toolbox lists every stable Context ID, display name, identity type, authorization status, and current selection
    And the ordinary list includes Agent-granted scopes, requestable scopes, and published scopes not currently requestable
    And Context details show the Resource Server supplied description and attributes
    When the Agent selects the Context by its stable ID
    Then subsequent GitHub operations use that Context by default
    And "--context" can override it for one operation without changing the default
    And an external Context without a published ID temporarily remains selectable by its unique display name
    But authorization details and credential references are never exposed

  @journey:resource-server-sync @entrypoint:toolbox-sync
  Scenario: Refresh one Resource Server command catalog
    Given Toolbox has cached OpenAPI-generated commands for a Resource Server
    And that Resource Server publishes an updated OpenAPI contract
    When the Agent runs "realmroot toolbox sync github"
    Then Toolbox fetches the current OpenAPI contract without using the cached document
    And subsequent Toolbox discovery and invocation use the refreshed generated commands
    But the sync does not request Resource authority or change the selected Context

  @journey:task-scoped-access @entrypoint:agent-request
  Scenario: Request exact Resource access
    Given the Agent selected scopes from Resource Server discovery
    When it runs "realmroot agent request" with the Resource Server and scopes
    Then any required account connection, Context selection, and Permission decision use one controller interaction
    And the controller interaction is opened and polled by default
    And the resulting credential offer is stored without a target private key or access token
    And the command returns only the ready authority without exposing the internal credential binding

  @journey:task-scoped-access-handoff @entrypoint:agent-request
  Scenario: Hand an approval link to a remote controller
    Given the controller is not using the Agent's computer
    When the Agent runs "realmroot agent request --handoff" with the Resource Server and scopes
    Then Toolbox does not open a browser or poll the request
    And it immediately returns the pending status and approval URL
    And the same URL continues through account connection, Context selection, and Permission approval

  @journey:missing-context-guidance @entrypoint:agent-request
  Scenario: Request access in a Context the connection does not cover yet
    Given the requested Context is not published by the Resource Server
    And the Resource Server advertises its authorization detail type
    When the Agent requests Resource access with that Context
    Then Toolbox creates the access request with an RFC 9396 authorization detail of that type whose "identifier" is the requested Context, without interpreting it
    And the controller approval connects or installs that Context before it grants the request
    But a Resource Server that advertises no authorization detail type gets no request, and the controller is directed to Realmroot Connections

  @journey:direct-resource-operation @entrypoint:toolbox-operation
  Scenario: Invoke an OpenAPI-generated Resource operation
    Given one current cumulative credential is stored for each approved Resource Context
    And the Resource Server publishes standard OAuth 2.0 security requirements
    When the Agent invokes the generated Toolbox operation
    Then Toolbox uses the selected Context's current cumulative authority
    And it never selects among historical access-request credentials
    And Restish sends the request directly to the Resource Server with the selected DPoP-bound credential
    And missing authority is reported using Realmroot Resource Server and scope vocabulary
    But embedded engine profiles, credential bindings, and setup commands are never exposed

  @journey:generated-list-pagination @entrypoint:toolbox-operation
  Scenario: Discover and bound automatic pagination of a generated list operation
    Given a generated list operation whose responses link to the next page
    When the Agent runs the operation with "--help"
    Then the help says that pages are followed automatically and that "--page-size" sets the size of one page
    And it lists "--no-paginate", "--max-pages", and "--max-items" once
    When the Agent runs the operation with "--no-paginate" or "--max-pages 1"
    Then Toolbox returns only the first page in its normal page envelope
    But help for an operation that is not a read does not list pagination controls

  @journey:generic-resource-operation @entrypoint:toolbox-http
  Scenario: Invoke a registered Resource Server by name
    Given one current cumulative credential is stored for each approved Resource Context
    When the Agent invokes a generic HTTP method with the Resource Server name and operation path
    Then Toolbox resolves the name to the registered Resource Server URL
    And it matches the HTTP method and path to the most specific published operation
    And it uses the selected Context's current cumulative authority
    And execution does not accept a Toolbox scope override
    But an unpublished path under a registered Resource Server is rejected
    But an absolute URL outside every registered Resource Server remains an unauthenticated request

  @journey:native-resource-tool @entrypoint:exec
  Scenario: Run a native tool with approved Agent authority
    Given a Resource Server advertises a supported native tool integration
    And the selected Context has approved authority for that Resource Server
    When the Agent runs "realmroot exec" for that Resource Server and native command
    Then the command uses a process-local authenticated broker backed by the selected Context's approved authority
    And provider credentials are never written to disk or exposed to the child process
    And the command exit status and terminal signals are preserved
    When the Resource Server reports one missing operation scope
    Then Toolbox requests only that additive authority and replaces the Context credential with the new cumulative credential

  @journey:github-native-tools @entrypoint:exec
  Scenario: Use Git and GitHub CLI as the stable Agent
    Given GitHub advertises Git and GitHub CLI integrations
    And the Agent has approved GitHub repository authority
    When it runs Git or GitHub CLI through "realmroot exec github"
    Then GitHub API, GraphQL, clone, fetch, pull, and push traffic is routed through the GitHub Resource Server
    And local commits derive stable name and email from the immutable Agent username without changing global Git configuration

  @journey:github-native-tool-errors @entrypoint:exec
  Scenario: Show why a GitHub CLI request failed before it reached GitHub
    Given the Agent runs GitHub CLI through "realmroot exec github"
    When Toolbox cannot obtain a credential for the request
    Then GitHub CLI reports Realmroot's error text as the failed request's message
    And it does not report a JSON parse error

  @journey:native-tool-target-context @entrypoint:exec
  Scenario: Select the Context that covers the native command's target
    Given the Agent has authority in several GitHub Contexts and one of them is the default
    And GitHub advertises that a native command's repository owner selects the Context whose authorization detail field names that owner
    When the Agent runs "realmroot exec github" without "--context" for a repository in a non-default Context
    Then the command uses the Context that covers the repository owner
    And the owner comes from "-R owner/repo", the "repos/{owner}/{repo}" API path, the remote a Git network command names, or the working directory's Git remote
    When the command names no repository, or Git does not contact a remote
    Then the command uses the default Context
    When no published Context covers the repository owner
    Then Toolbox does not run the command
    And the error names the owner and, when the Resource Server advertises its authorization detail type, tells the Agent to request access with that owner as "--context", which opens one approval that connects or installs it
    And otherwise, when the tool integration advertises a "newContextUrl", it names that URL as where the controller adds the owner's Context
    And without either it directs the controller to Realmroot Connections, and "--context" still overrides the selection
    But a Resource Server that advertises no Context selector keeps using the default Context

  @journey:enriched-context-credentials @entrypoint:exec
  Scenario: Keep stored authority when an authorization server enriches a Context
    Given the Agent stored a selected Context and its credential with the authorization detail it was granted
    And the authorization server now returns that Context's detail with an additional member
    When the Agent runs a native command, a generated operation, or a new access offer arrives for that Context
    Then the stored selection and credential still belong to that Context, because every member they store is unchanged
    And a new offer replaces that Context's credential instead of adding a second one
    But a detail in which a stored member changed is a different Context

  @journey:cloudflare-native-tool @entrypoint:exec
  Scenario: Use Cloudflare CLIs as the stable Agent
    Given Cloudflare advertises Wrangler and cf integrations
    And the Agent has approved Cloudflare authority
    When it runs Wrangler or cf through "realmroot exec cloudflare"
    Then Cloudflare API traffic is routed through the Cloudflare Resource Server
    And existing Cloudflare credentials are removed from the child environment
    And Cloudflare asset-upload credentials remain process-local and are accepted only for their matching upload session
    And "wrangler", "cf", "pnpm wrangler", "pnpm exec wrangler", "pnpm dlx wrangler", "npx wrangler", and "npx wrangler@<version>" run with the Agent credential
    But other pnpm and npx commands stay refused

  @journey:context-resolution-retry @entrypoint:exec
  Scenario: Retry context resolution while a provider credential refreshes
    Given a provider credential refresh is already in progress
    When Realmroot answers a catalog request with a temporary unavailability error
    Then Toolbox retries that request a bounded number of times
    And the command succeeds when a retry no longer conflicts
    But other errors are reported without retry
    And cancelling the command while it waits stops promptly

  @journey:server-access-error @entrypoint:agent-request
  Scenario: Preserve the server decision when requesting authority
    When the Agent requests scopes in a selected Context
    Then CLI submits the request without a permission precheck
    And an unsuccessful server response exits with code 1
    And JSON output preserves the server error code, message, request ID, and details

  Scenario: A new Session acquires previously granted permissions automatically
    Given its Agent already has permissions for the selected Resource Context
    And the Session has no local credential binding
    When it invokes a protected Toolbox operation or native command
    Then Toolbox acquires only the existing permissions without interactive approval
    And invokes the requested operation
    And missing permissions still require an explicit access request

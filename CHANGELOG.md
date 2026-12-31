# Changelog

## 2.0.0 (unreleased)

2.0 has breaking changes. [UPGRADE-2.0.md](UPGRADE-2.0.md) lists what to change for each of them.

### Breaking changes

- League OAuth2 Server Bundle 0.10 and Symfony 7.3 are no longer supported. The bundle requires League OAuth2 Server Bundle 1.2 or 2.0 and Symfony 7.4, or 8.1 and later. `AccessTokenRepositoryDecorator`, `LeagueCompatibilityPass` and `ResourceBoundAccessToken` are removed.
- Symfony 8.0 is no longer supported: none of its releases has the security fixes below.
- symfony/http-client 7.4.24 or 8.1.12 is required. The client ID metadata document is fetched through `NoPrivateNetworkHttpClient`, which before these releases could connect to another IP than the one it checked for a host it had resolved before (CVE-2026-123119), and dropped the default options of the app's `http_client`, such as its proxy and TLS settings (CVE-2026-133758).
- symfony/http-foundation 7.4.23 or 8.1.11 is required. Before these releases, `NoPrivateNetworkHttpClient` let IPv6 addresses that embed a private IPv4 address through (CVE-2026-48736), and a request URI starting with `//` could make the URLs that the consent flow redirects to point to another host (CVE-2026-135802).
- symfony/routing 7.4.24 or 8.1.12 is required. The URL the consent page sends the user back to is generated from the query of the client's authorize request, and before these releases a query parameter could make it point to another host (CVE-2026-133746).
- symfony/http-kernel 7.4 or 8.1.1 is required. Version 8.1.0 skips the `kernel.response` listeners when a `kernel.controller` listener throws, so a denied tool call got a `403` without the WWW-Authenticate challenge.
- symfony/mcp-bundle 0.13 and 0.14 are no longer supported. They need mcp/sdk 0.8, which has a security advisory (GHSA-f4rf-6ghj-mhr6) and which Composer refuses to install. The bundle requires symfony/mcp-bundle 0.15.
- Remove Dynamic Client Registration (RFC 7591) and the `dcr` option, use client ID metadata documents and the `cimd` option instead
- Remove the `{authorization_prefix}/register` route and `registration_endpoint` from the authorization server metadata
- Remove `DynamicClientRegistrationController`, `LeagueClientSynchronizer::persistFromDcr()` and `IssuerResolver::registrationUrl()`
- Remove the `$passwordHasher` argument of `LeagueClientSynchronizer`
- Remove the `login_route` and `redirect_query_param` options, require login on League's authorize route in `access_control` instead
- Remove `LoginRedirectListener`, use the entry point of the firewall instead
- Remove the `consent: page` option value, remove the option to use the consent page
- Remove the `consent: auto` option value, use `consent: { auto_approve: true }` instead
- `public_base_url` is required unless `framework.trusted_hosts` is set; otherwise the container fails to compile (#5), or, when the trusted hosts come from an empty env var such as Symfony's default `SYMFONY_TRUSTED_HOSTS`, every request that needs the issuer fails with a `LogicException`.
- MCP authorize requests without an S256 `code_challenge` are rejected, for public and confidential clients alike (#4).
- Only an RFC 8707 `resource` parameter that names an MCP endpoint marks an authorize or token request as MCP. A scope listed in `scopes` no longer does, so other clients of the same authorization server can use the same scope names. A token request without `resource`, also one with a refresh token, gets a token without the `resource` claim, which the MCP endpoint rejects. `McpRequestGuard::scopesIncludeMcp()` and the `$scopes` argument of `isMcpToken()`, `targetsMcp()` and `AccessTokenResourceClaims::claims()` are removed.
- The consent page only shows and approves the authorize request it was opened for, through an opaque `consent_id` in the session. The page no longer reads `client_name`, `redirect_host` or the authorize parameters from its query string (#1).
- Fetching a client ID metadata document follows no redirects, blocks private and loopback addresses, stops after 10 seconds and 5 KB, and only accepts `https` or loopback `http` redirect URIs in the document (#7).
- League's authorize and token endpoints are recognized by League's controllers instead of by a path under `authorization_prefix`. `authorization_prefix` now only places this bundle's consent route. `McpRequestGuard::isAuthorizePath()`, `isTokenPath()`, `authorizePath()` and `tokenPath()`, and `IssuerResolver::authorizeUrl()` and `tokenUrl()` are removed.
- The listener that issued MCP password grant tokens for the user of the current session is removed. MCP does not allow the password grant.
- The bundle's consent page posts a `decision` field (`approve` or `deny`). An overridden `@McpOauth/consent.html.twig` must post `decision=approve` to approve.
- A CIMD client is only created or updated when an MCP authorize request reaches League's authorize controller with a logged-in user. `CimdRequestListener` now runs on `kernel.controller`, after the firewall, instead of on `kernel.request` before it. An anonymous MCP authorize request with a URL `client_id` that does reach the controller is denied. The token endpoint no longer creates a client and fails with `invalid_client` for a CIMD client that was never authorized.
- The `McpOauthSettings` constructor no longer has the `$authorizationPrefix`, `$loginRoute`, `$redirectQueryParam`, `$consent`, `$dcrEnabled` and `$dcrRedirectUriSchemes` arguments, and `ConsentListener` no longer has the `PENDING_SESSION_KEY` and `APPROVED_SESSION_KEY` constants; use `ConsentDecisions` instead.

### Added

- `#[IsGrantedTool]` of symfony/ai-bundle is checked on MCP tools called over HTTP. A denied call gets `403 insufficient_scope`, so the client can authorize again with the scopes it needs. The bundle requires symfony/ai-bundle 0.13.
- `challenge_scope_provider`: a `ChallengeScopeProviderInterface` service that decides the scopes in the WWW-Authenticate challenge, for example from a database. It gets the denied access check of a `403`. The default names the scopes in `scopes`.
- `consent.entry_point`: a `ConsentEntryPointInterface` service that asks for consent, with `ConsentDecisions` to record the user's decision from your own page. The bundle's page is the default entry point and has a Deny button.
- `consent.auto_approve`, and `consent: false` to leave the decision to your own `AuthorizationRequestResolveEvent` listener. PKCE S256 is still required for MCP clients.
- `CimdClientSaveEvent`, dispatched right before a CIMD client is saved, with the client, the URL of its metadata document, the document, and whether the client is new. Use it instead of League's `PreSaveClientEvent` to fill in your own fields on CIMD clients.
- `cimd: false` turns CIMD off; `enabled: false` keeps working.
- `resource_paths` sets the protected MCP paths when the mcp-bundle routes are imported with a prefix.
- `AuthorizationServerMetadata::extend()` adds this bundle's fields to an authorization server metadata document that your app serves itself.
- One route file per endpoint under `config/routes/`, so an app can import only the routes it needs. `config/routes.yaml` still imports all of them.
- Support for League OAuth2 Server Bundle 2.0, symfony/mcp-bundle 0.14 (#2) and 0.15.
- GitHub Actions CI (#8).

### Changed

- CIMD creates clients with the class set in `league_oauth2_server.client.classname`.
- A stored CIMD client gets the new `client_name` and `redirect_uris` when its metadata document changes.
- A CIMD client that lists `http://localhost/<path>` may use that redirect URI with any port, as League already allows for `127.0.0.1` and `[::1]`. League gets the listed URI, and the port is put back in its redirect.
- The resource claims are merged into the extra claims that other listeners set on the access token, instead of replacing them.
- `scopes: []` leaves `scopes_supported` out of both metadata documents and `scope` out of the `WWW-Authenticate` challenge.
- A `WWW-Authenticate` challenge that already has a `resource_metadata` parameter, such as the one of Symfony's `access_token` authenticator, is left as it is.
- Anonymous users on an MCP authorize request are left to the firewall's entry point.
- After consent, the user is sent back to the authorize URL as the client sent it, with the URL `client_id` of a CIMD client and the port of its localhost redirect URI, so the CIMD checks run again. The decision is bound to that query.
- Two concurrent first authorize requests of a new CIMD client no longer end in a `500`: the request whose save fails gets a `503` with `Retry-After: 1`.
- RFC 9207 `iss` is appended to the query or fragment of League's redirect as it is, so the rest of the client's redirect URI keeps its exact form (`tenant.id`, repeated names, encoded names).
- An app with `framework.csrf_protection: false` can use the bundle again. Only the bundle's consent page needs CSRF protection, and it fails with a `LogicException` when it is used without.
- A percent-encoded path of an MCP endpoint, such as `/%5Fmcp`, is recognized as that endpoint, so the token audience check and the `WWW-Authenticate` challenge apply to it too. Before, such a request reached the endpoint without them.
- `CimdClientAuthorizeEvent`, dispatched every time a user authorizes a CIMD client, after the client is stored.
- `ClientIdMetadataDocument::$logoUri`, the document's `logo_uri` when it is an `https` URL on a trusted domain.

## 1.2.0

- The query parameter that carries the authorize URL to the login page is configurable with `redirect_query_param`.

## 1.1.0

- Support for symfony/mcp-bundle 0.13.

## 1.0.0

- First release.

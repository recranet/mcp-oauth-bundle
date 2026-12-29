# Upgrade from 1.x to 2.0

## Requirements

- On League OAuth2 Server Bundle 0.10, upgrade to League OAuth2 Server Bundle 1.2 or later first (it needs Symfony 7.4 or 8), and follow League's own upgrade notes. This bundle needs League 1.2 or 2.0 and Symfony 7.4, or 8.1 and later.
- On Symfony 8.0, upgrade to Symfony 8.1 or later. On Symfony 7.4 or 8.1, update symfony/http-client and symfony/routing to 7.4.24 or 8.1.12, and symfony/http-foundation to 7.4.23 or 8.1.11, or later.
- On symfony/mcp-bundle 0.13 or 0.14, upgrade to symfony/mcp-bundle 0.15 (with mcp/sdk 0.9) and follow its own upgrade notes.

## Configuration

- Set `mcp_oauth.public_base_url` to the public origin of your app, or configure `framework.trusted_hosts`. Without either, the container fails to compile, or, when the trusted hosts come from an env var that is empty, the metadata endpoints and MCP authorize requests fail.

  ```yaml
  mcp_oauth:
      public_base_url: https://mcp.example.com
  ```

- Replace `consent: auto` with `consent: { auto_approve: true }`, and remove `consent: page`. The strings are rejected.
- Remove `login_route` and `redirect_query_param`, and require login on League's authorize route in `access_control`, so your firewall's entry point sends anonymous users to login and back:

  ```yaml
  security:
      access_control:
          - { path: '^/oauth2/authorize', roles: IS_AUTHENTICATED_REMEMBERED }
  ```

  Both options are rejected. To use a different login for MCP, set the `entry_point` of the firewall.

- Replace the `dcr` option with `cimd`, which is on by default, and list the domains of your MCP clients in `cimd.trusted_domains` (default `claude.ai`, `vscode.dev` and `cursor.com`). The configuration is rejected while `dcr` is set, also with `dcr.enabled: false`. Remove `register` from the public firewall pattern in `security.yaml`, and the rate limiter you defined for `dcr.rate_limiter`.
- If you import League's routes under another prefix than `authorization_prefix`, nothing changes anymore: League's endpoints are found through their controllers. `authorization_prefix` now only places this bundle's consent route.

## Clients

- Dynamic client registration (RFC 7591) is removed: `{authorization_prefix}/register` no longer exists and the metadata has no `registration_endpoint`. Clients that registered before stay stored in League and keep working. MCP clients register with a client ID metadata document (CIMD) instead: add their domain to `cimd.trusted_domains`. For a client without CIMD support, create a League client yourself with `league:oauth2-server:create-client`.
- MCP clients must send an S256 `code_challenge` on every authorize request, also confidential clients.
- MCP clients must send the RFC 8707 `resource` parameter on every authorize and token request, also when they refresh a token. A scope listed in `scopes` no longer marks a request as MCP, and a token issued without `resource` is rejected on the MCP endpoint.
- The password grant is not supported for MCP clients anymore. Use the authorization code grant.
- Client ID metadata documents are fetched without following redirects, from public addresses only, within 10 seconds and 5 KB.
- A CIMD client is only stored when a logged-in user reaches League's authorize controller. A client that only calls the token endpoint with a URL `client_id` it never authorized gets `invalid_client`. Require login on League's authorize route in `access_control`, so anonymous users are sent to login before a client is stored.

## Consent

- Pending consent requests stored in the session by 1.x are ignored after the upgrade. A user who was on the consent page during the upgrade starts the authorization again.
- If you override `@McpOauth/consent.html.twig`, post a `decision` field: `approve` to approve, `deny` to deny. A form without it gets a `400` response.
- Links to the consent page with `client_name`, `redirect_host` or authorize parameters in the query string no longer work. The page reads the request from the session through its `consent_id`.
- If your app resolves League's `AuthorizationRequestResolveEvent` in its own listener, set `consent: false`.

## Code

- `McpOauthSettings` no longer has `$authorizationPrefix`, `$loginRoute`, `$redirectQueryParam`, `$consent`, `$dcrEnabled` and `$dcrRedirectUriSchemes`.
- `ConsentListener::PENDING_SESSION_KEY` and `ConsentListener::APPROVED_SESSION_KEY` are removed. Use `ConsentDecisions` to find a pending request and record a decision.
- `McpRequestGuard::isAuthorizePath()`, `isTokenPath()`, `authorizePath()` and `tokenPath()` are removed; use `isAuthorizeRequest()` and `isTokenRequest()`. `IssuerResolver::authorizeUrl()` and `tokenUrl()` are removed; generate League's `oauth2_authorize` and `oauth2_token` routes instead.
- `McpRequestGuard::scopesIncludeMcp()` is removed, and `isMcpToken()`, `targetsMcp()` and `AccessTokenResourceClaims::claims()` no longer take scopes. `AccessTokenResourceClaims` no longer takes `IssuerResolver` as its third argument, and `McpRequestGuard` no longer takes `McpOauthSettings` as its first.
- `UserResolveListener` and `LoginRedirectListener` are removed.
- `DynamicClientRegistrationController`, `LeagueClientSynchronizer::persistFromDcr()` and `IssuerResolver::registrationUrl()` are removed.
- `AccessTokenRepositoryDecorator`, `LeagueCompatibilityPass` and `ResourceBoundAccessToken` are removed. `LeagueClientSynchronizer` takes the event dispatcher as its second argument, before the client manager, and no longer takes a password hasher.

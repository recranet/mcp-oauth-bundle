# McpOauthBundle

Claude, Cursor, and the MCP Inspector cannot complete OAuth against a Symfony MCP server that only has mcp-bundle and League. Neither implements [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):

- [`mcp/sdk`](https://github.com/modelcontextprotocol/php-sdk) and [`symfony/mcp-bundle`](https://github.com/symfony/mcp-bundle) expose JSON-RPC tools over HTTP. The SDK is an OAuth resource server at most: it validates Bearer tokens and may proxy to an upstream IdP. It will not issue tokens, run login or consent, or register clients. That is [explicitly out of scope](https://github.com/modelcontextprotocol/php-sdk/blob/main/adr/0001-oauth-authorization-server-out-of-scope.md).
- [`league/oauth2-server-bundle`](https://github.com/thephpleague/oauth2-server-bundle) (`^1.2 || ^2.0`) gives you `/authorize`, `/token`, PKCE, and JWT. It does not implement MCP discovery, CIMD, or resource indicators.

This bundle sits on top of both and adds RFC 8414 / 9728 discovery, CIMD, resource-bound tokens, RFC 9207 `iss`, and the WWW-Authenticate challenge that points clients at protected-resource metadata.

Install it next to mcp-bundle and League, and clients can discover the authorization server, register via CIMD (or deprecated DCR), and call the MCP HTTP endpoint with a resource-bound Bearer token.

This bundle only touches MCP. Other routes and other League clients on the same authorization server are left alone. DCR still accepts public PKCE clients and confidential `client_secret_post` (Claude).

## Getting started

`composer require recranet/mcp-oauth-bundle` also installs mcp-bundle and League. You still configure those packages in your app. The bundle needs PHP 8.2 or later, Symfony 7.4 or 8.1 and later, symfony/mcp-bundle 0.15 and League OAuth2 Server Bundle 1.2 or 2.0.

Register the bundle and import its routes:

```php
// config/bundles.php
return [
    Recranet\McpOauthBundle\McpOauthBundle::class => ['all' => true],
];
```

```yaml
# config/routes.yaml
mcp_oauth:
    resource: '@McpOauthBundle/config/routes.yaml'

oauth2:
    resource: '@LeagueOAuth2ServerBundle/config/routes.php'
    prefix: /oauth2
```

That import covers well-known metadata, DCR `/register`, and consent. If your app already has some of these routes, import only the [route files](docs/configuration.md#routes) you need. League `/authorize` and `/token` come from the `oauth2` import, under any prefix: the bundle finds them through League's controllers and links to League's `oauth2_authorize` and `oauth2_token` routes.

Enable at least one MCP HTTP server. Those HTTP paths are the resources this bundle protects.

```yaml
# config/packages/mcp.yaml
mcp:
    servers:
        default:
            transports:
                http: true
            http:
                path: /_mcp   # keep this explicit: mcp-bundle defaults to /mcp/<name>
            registry: '*'
```

Set the public origin used as OAuth issuer. MCP authorize requests need a logged-in user: require login on League's authorize route in `access_control` (see below), so your firewall's entry point sends anonymous users to your login page and back. After login, the bundle asks for consent on its own page at `{authorization_prefix}/consent`. Set `consent.auto_approve: true` to skip it, `consent.entry_point` to use your own page, or `consent: false` when your app already decides in its own League listener (see [Consent](docs/configuration.md#consent)).

```yaml
# config/packages/mcp_oauth.yaml
mcp_oauth:
    public_base_url: https://mcp.example.com   # or configure framework.trusted_hosts
    # consent:
    #     auto_approve: true
```

The full option list is in [docs/configuration.md](docs/configuration.md).

Configure League yourself (keys, grants, scopes, persistence). Copy what you need:

```yaml
# config/packages/league_oauth2_server.yaml
league_oauth2_server:
    authorization_server:
        private_key: '%kernel.project_dir%/config/jwt/private.pem'
        encryption_key: '%env(OAUTH2_ENCRYPTION_KEY)%'
        enable_client_credentials_grant: false
        enable_password_grant: false
        enable_implicit_grant: false
        enable_auth_code_grant: true
        enable_refresh_token_grant: true
        require_code_challenge_for_public_clients: true
    resource_server:
        public_key: '%kernel.project_dir%/config/jwt/public.pem'
    scopes:
        available: [mcp]
        default: [mcp]
    persistence:
        doctrine:
            entity_manager: default
```

Keep `scopes.available` in sync with `mcp_oauth.scopes` (default `[mcp]`), or set `mcp_oauth.scopes: []` and `dcr: false` when your scopes have nothing MCP-specific (see [Scopes](docs/configuration.md#scopes)). This bundle's RFC 8414 endpoint advertises `authorization_code` + `refresh_token` only: leave password / implicit / client_credentials off, or serve your own metadata and add the MCP fields to it (see [Authorization server metadata](docs/configuration.md#authorization-server-metadata)).

```bash
php bin/console league:oauth2-server:generate-keypair
```

If you use League's Doctrine persistence, run migrations for the `oauth2_*` tables.

Protect the MCP endpoint and leave token, register, and well-known public:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        mcp:
            pattern: '^/_mcp'
            stateless: true
            oauth2: true
        oauth2_public:
            pattern: ^/(oauth2/(token|register)|\\.well-known)
            security: false
        main:
            pattern: ^/
            # your session login (form_login, access_token, …)

    access_control:
        - { path: '^/_mcp', roles: IS_AUTHENTICATED_FULLY }
        - { path: '^/oauth2/authorize', roles: IS_AUTHENTICATED_REMEMBERED }
        - { path: '^%mcp_oauth.authorization_prefix%/consent', roles: IS_AUTHENTICATED_REMEMBERED }
```

The entry point of the `main` firewall, for example `form_login`, sends anonymous users on League's authorize route to login and back. To use a different login for MCP, set the `entry_point` of that firewall (see [Login](docs/configuration.md#login)).

Behind a reverse proxy, set `mcp_oauth.public_base_url` to the public origin (and Symfony `trusted_proxies`) so issuer and resource URLs are not `http://127.0.0.1`.

## Scopes per request

To require scopes per MCP request, enable `scope_policy`. A request whose League token lacks one of them gets `403` with `WWW-Authenticate: Bearer resource_metadata="…", scope="…", error="insufficient_scope"`, where `scope` lists every scope the request needs, so the client can authorize again with them. As in the MCP SDK's `ScopePolicy` (mcp/sdk 0.9 or later), a request needs the `default` scopes, those of its JSON-RPC method in `methods` and, for `tools/call`, those of the tool in `tools`. A granted scope also grants the scopes `implies` lists for it.

```yaml
mcp_oauth:
    scopes: [mcp, files:read, files:write, files:admin]
    scope_policy:
        default: [mcp]
        tools:
            delete_file: [files:write]
        implies:
            files:admin: [files:read, files:write]
```

Or declare the scopes of a tool next to its `#[McpTool]`. On a class, `#[RequiresScope]` applies to every tool of the class:

```php
use Recranet\McpOauthBundle\Attribute\RequiresScope;

#[McpTool(name: 'read_file')]
#[RequiresScope('files:read')]
public function readFile(string $path): string
```

Declare the scopes of a tool in `tools` or with the attribute, not both. Every scope of the policy must be listed in `scopes`, unless that is `[]`. The check runs after the firewall, on League's `OAuth2Token` only; keep user roles on `#[IsGranted]`.

## Isolation

Kernel listeners are registered globally, but they return immediately unless the request is MCP:

- exact `mcp.servers.*.http.path`, or `mcp_oauth.resource_paths` when set (trailing slash allowed, not `/_mcp-admin`)
- League's authorize or token controller (also when the app forwards to it from its own consent action), and the request targets MCP: its RFC 8707 `resource` parameter is the canonical MCP URI

WWW-Authenticate and audience checks apply only to the MCP HTTP endpoint. Login redirect, `iss`, CIMD rewrite, and consent apply only to MCP authorize/token. Extra JWT `resource`/`aud` claims are added only when issuing an MCP token.

Well-known metadata (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`) is mounted at the host root because RFC 8414 / 9728 require it. Those are this bundle's own routes.

If you share one League authorization server with non-MCP clients, they may use the scopes of `mcp_oauth.scopes` too: without an MCP `resource`, their requests are not MCP.

## Documentation

- [Option reference](docs/configuration.md)
- [RFC map](docs/rfc.md)
- [DCR deprecation](docs/deprecations.md)
- [Changelog](CHANGELOG.md) and [upgrading to 2.0](UPGRADE-2.0.md)

## License

MIT

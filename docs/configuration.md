# Configuration reference

Install, League wiring, and `security.yaml` live in the [Getting started](../README.md#getting-started) section of the README. This page is the `mcp_oauth` option list.

## Options

| Key | Type | Default | Required |
|---|---|---|---|
| `authorization_prefix` | string | `/oauth2` | no |
| `resource_paths` | string[] | `[]` (read from `mcp.servers.*.http.path`) | no |
| `scopes` | string[] | `[mcp]` | no |
| `login_route` | string or null | `null` | no, deprecated (see [Login](#login)) |
| `redirect_query_param` | string | `_target_path` | no, deprecated (see [Login](#login)) |
| `consent.enabled` | bool | `true` | no |
| `consent.entry_point` | service id | `Recranet\McpOauthBundle\Consent\PageConsentEntryPoint` | no |
| `consent.auto_approve` | bool | `false` | no |
| `cimd.enabled` | bool | `true` (`cimd: false` turns CIMD off) | no |
| `cimd.trusted_domains` | string[] | claude.ai, vscode.dev, cursor.com | no |
| `dcr.enabled` | bool | `true` (`dcr: false` turns DCR off) | no |
| `dcr.redirect_uri_schemes` | string[] | `[]` | no |
| `dcr.rate_limiter` | string or null | `null` | no |
| `scope_policy.enabled` | bool | `false` (`scope_policy: true` turns it on) | no |
| `scope_policy.default` | string[] | `[]` | no |
| `scope_policy.methods` | map of string[] | `{}` | no |
| `scope_policy.tools` | map of string[] | `{}` (plus `#[RequiresScope]`) | no |
| `scope_policy.implies` | map of string[] | `{}` | no |
| `resource_indicators` | bool | `true` | no |
| `issuer_identification` | bool | `true` | no |
| `public_base_url` | string or null | `null` | yes, unless `framework.trusted_hosts` is set |

```yaml
mcp_oauth:
    # Prefix of this bundle's register and consent routes.
    authorization_prefix: /oauth2

    # Paths of the protected MCP HTTP endpoints. Empty: read from mcp.servers.*.http.path.
    resource_paths: []

    # Advertised in scopes_supported and in the WWW-Authenticate challenge, and set on the clients that CIMD and DCR create.
    # [] advertises no scopes and leaves the scopes of those clients to League; see "Scopes" below.
    scopes: [mcp]

    # false: your own AuthorizationRequestResolveEvent listener decides; see "Consent" below.
    consent:
        # Service that asks the user for consent. The default redirects to this bundle's consent page.
        entry_point: Recranet\McpOauthBundle\Consent\PageConsentEntryPoint
        # Approve MCP authorize requests right after login, without asking.
        auto_approve: false

    cimd:
        enabled: true
        trusted_domains:
            - claude.ai
            - vscode.dev
            - cursor.com

    dcr:
        enabled: true   # Deprecated; see docs/deprecations.md
        # Extra redirect URI schemes for native apps (RFC 8252), e.g. com.example.app.
        # https and loopback http (127.0.0.1, [::1], localhost) are always accepted.
        redirect_uri_schemes: []
        # Name of a framework.rate_limiter limiter, applied per client IP.
        rate_limiter: ~

    # Scopes per MCP request, answered with 403 insufficient_scope; see "Scopes per request" in the README.
    scope_policy:
        enabled: false
        default: []       # every request
        methods: {}       # per JSON-RPC method, e.g. 'tools/call': [mcp:tools]
        tools: {}         # per tool name, e.g. delete_file: [files:write]
        implies: {}       # e.g. files:admin: [files:write]

    resource_indicators: true
    issuer_identification: true

    # Public origin used as issuer and MCP resource base.
    public_base_url: https://mcp.example.com
```

League's authorize and token endpoints are found through League's controllers and routes (`oauth2_authorize`, `oauth2_token`), so League's routes can be imported under any prefix. `scopes` must stay in sync with League `scopes.available`.

Set `public_base_url` to the public origin of the app. Without it, the issuer and the MCP resource URIs are built from the request `Host` header and the metadata is cached publicly, so anyone could poison a shared cache with a forged host. Leaving it empty is only allowed when [`framework.trusted_hosts`](https://symfony.com/doc/current/reference/configuration/framework.html#trusted-hosts) is configured; otherwise the container fails to compile, and when the trusted hosts come from an env var that is empty, such as Symfony's default `SYMFONY_TRUSTED_HOSTS`, every request that needs the issuer fails with a `LogicException`. Behind a reverse proxy, also configure Symfony `trusted_proxies`.

HTTP paths come from mcp-bundle `mcp.servers.*.http.path`, and every HTTP server is a protected resource. When you import the mcp-bundle routes with a prefix or host, those paths are not the real ones: list the paths the endpoints are served at in `resource_paths`, which then replaces what is read from `mcp.servers`. The firewall `pattern` is written in the app (`^/_mcp`, or a regex covering several paths).

## Routes

`@McpOauthBundle/config/routes.yaml` imports every route of this bundle. To import only some of them, for example because your app already has its own authorization server metadata or consent page, import the files under `@McpOauthBundle/config/routes/` instead:

| File | Routes | Import it when |
|---|---|---|
| `authorization_server_metadata.yaml` | `/.well-known/oauth-authorization-server` and `/{path}` | your app has no RFC 8414 metadata of its own (see [Authorization server metadata](#authorization-server-metadata)) |
| `protected_resource_metadata.yaml` | `/.well-known/oauth-protected-resource` and `/{path}` | your MCP firewall doesn't use Symfony's `resource_metadata` option (see [Symfony's protected resource metadata](#symfonys-protected-resource-metadata)) |
| `registration.yaml` | `{authorization_prefix}/register` | `dcr.enabled` is true |
| `consent.yaml` | `{authorization_prefix}/consent` | `consent.entry_point` is this bundle's page (the default) |

```yaml
# config/routes/mcp_oauth.yaml
mcp_oauth_protected_resource_metadata:
    resource: '@McpOauthBundle/config/routes/protected_resource_metadata.yaml'
```

## Symfony's protected resource metadata

Since Symfony 8.2, the `access_token` authenticator has a `resource_metadata` option. With it, the firewall serves its own RFC 9728 document and adds a `resource_metadata` parameter to its `WWW-Authenticate` challenge. When your MCP firewall uses that option, don't import `protected_resource_metadata.yaml`, because both would serve the same well-known path. This bundle leaves a challenge that already has a `resource_metadata` parameter as it is, and only writes its own challenge on MCP responses without one. Set its `resource` to the URL of the MCP endpoint and its `authorization_servers` to this bundle's issuer, so that both match the tokens and metadata this bundle produces.

## Authorization server metadata

When your app already serves `/.well-known/oauth-authorization-server`, for example because it has more grants or its scopes come from a database, don't import `authorization_server_metadata.yaml`. Add this bundle's fields to your own document with `AuthorizationServerMetadata::extend()`:

```php
use Recranet\McpOauthBundle\OAuth\AuthorizationServerMetadata;

#[Route('/.well-known/oauth-authorization-server', methods: ['GET'])]
public function metadata(Request $request, AuthorizationServerMetadata $metadata): JsonResponse
{
    return new JsonResponse($metadata->extend($request, [
        'authorization_endpoint' => $this->generateUrl('oauth2_authorize', [], UrlGeneratorInterface::ABSOLUTE_URL),
        'token_endpoint' => $this->generateUrl('oauth2_token', [], UrlGeneratorInterface::ABSOLUTE_URL),
        'response_types_supported' => ['code'],
        'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
        'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
        'scopes_supported' => $scopes,
    ]));
}
```

`extend()`:

- sets `issuer` to this bundle's issuer: `public_base_url`, or the origin of the request. MCP clients check that the issuer is the same in this document, in `authorization_servers` of the protected resource metadata and in the RFC 9207 `iss` parameter, so the issuer always comes from this bundle. Build your endpoint URLs from the same origin.
- adds `S256` to `code_challenge_methods_supported`.
- adds `none` to `token_endpoint_auth_methods_supported` while CIMD is on, because CIMD clients are public, and `client_secret_basic`, `client_secret_post` and `none` while DCR is on.
- sets `authorization_response_iss_parameter_supported`, `client_id_metadata_document_supported` and `registration_endpoint` when `issuer_identification`, `cimd.enabled` and `dcr.enabled` are on.

Everything else, such as endpoints, grants and scopes, stays as your app wrote it.

## Scopes

`scopes` lists the scopes of the MCP server. This bundle advertises them in `scopes_supported` of both metadata documents and in the `scope` of the WWW-Authenticate challenge, and sets them on the clients that CIMD and DCR create.

They don't decide whether a request is MCP: only an RFC 8707 `resource` parameter that names an MCP endpoint marks an authorize or token request as MCP, so other clients of the same authorization server can use the same scope names. MCP clients must send `resource` on both authorize and token requests, also when they refresh a token. A token request without it gets a token without the `resource` claim, which the MCP endpoint rejects while `resource_indicators` is on, and the URL `client_id` of a CIMD client is not recognized on it.

The scopes of `scope_policy` must be listed in `scopes`, unless it is `[]`.

Set `scopes: []` when your app has no MCP-specific scope, for example because its scopes come from a database:

- `scopes_supported` and the `scope` of the challenge are left out.
- clients created through CIMD get no scopes from this bundle, so League's default scopes or what your `CimdClientSaveEvent` or `PreSaveClientEvent` listener sets apply.
- DCR must be off (`dcr: false`); the configuration is rejected otherwise, because a client that anyone can register would not be limited to the MCP scopes.

This bundle can't carry `resource` from the authorize request over to the token request: League's authorization code and refresh token have no room for it. A token request with an MCP `resource` gets an MCP token, also for a code whose authorize request had no MCP `resource` and so skipped this bundle's consent and S256 checks. League denies an authorize request that no listener approves, so this takes a listener of your own that approves it: your `AuthorizationRequestResolveEvent` listener must decide on every authorize request of a client that can use the MCP server as if it targeted MCP.

## Login

MCP authorize requests need a logged-in user. Require login on League's authorize route in `access_control`, as in the [README](../README.md#getting-started). The firewall's entry point then starts the login: `form_login`, for example, saves the authorize URL as target path and sends the user back to it after login. To use a different login for MCP than for the rest of the app, set the `entry_point` of the firewall that covers League's authorize route; this bundle has no option for it.

`login_route` and `redirect_query_param` are deprecated and will be removed in the next major version. While `login_route` is set, this bundle still sends anonymous users on an MCP authorize request to that route, with the authorize URL in the `redirect_query_param` query parameter (`_target_path` by default). That only happens when `access_control` lets anonymous users reach League's authorize route. To upgrade, remove both options and require login on the authorize route instead.

## Consent

After login, this bundle asks the user to approve each MCP authorize request that has no decision yet. It keeps the request in the session under a random consent id, at most 5 per session, and calls the consent entry point with a `ConsentRequest`: the consent id, the client id and name, the requested scopes, the redirect URI and the authorize URL to send the user back to. A decision is used once, and only for an authorize request with exactly the same query, so a crafted link can't approve another client or another redirect URI. For a CIMD client, the authorize URL and the decision use the query as the client sent it, with the URL `client_id`, so the CIMD checks run again when the user is back.

- By default, `PageConsentEntryPoint` redirects to this bundle's page at `{authorization_prefix}/consent`. Import `consent.yaml` for it. The page needs `framework.csrf_protection`.
- `auto_approve: true` approves MCP authorize requests right after login, without calling the entry point.
- `consent: false` registers no consent listener at all; see [below](#when-to-use-consent-false).

### Your own consent page

Implement `ConsentEntryPointInterface`, set its service id in `consent.entry_point`, and record the user's decision with the `ConsentDecisions` service:

```php
use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\Consent\ConsentRequest;

final readonly class McpConsentEntryPoint implements ConsentEntryPointInterface
{
    public function __construct(private UrlGeneratorInterface $urlGenerator)
    {
    }

    public function start(Request $request, ConsentRequest $consent): Response
    {
        return new RedirectResponse($this->urlGenerator->generate('app_mcp_consent', ['consentId' => $consent->id]));
    }
}
```

```php
use Recranet\McpOauthBundle\Consent\ConsentDecisions;

#[Route('/mcp-consent/{consentId}', name: 'app_mcp_consent', methods: ['GET', 'POST'])]
public function consent(Request $request, string $consentId, ConsentDecisions $consentDecisions): Response
{
    $consent = $consentDecisions->find($consentId) ?? throw $this->createNotFoundException();

    if ($request->isMethod('POST') && $this->isCsrfTokenValid('mcp_consent', $request->request->getString('_token'))) {
        $consent = 'approve' === $request->request->getString('decision')
            ? $consentDecisions->approve($consentId)
            : $consentDecisions->deny($consentId);

        return $this->redirect($consent->authorizeUrl);
    }

    return $this->render('mcp/consent.html.twig', ['consent' => $consent]);
}
```

```yaml
mcp_oauth:
    consent:
        entry_point: App\Security\McpConsentEntryPoint
```

`find()` returns null and `approve()` and `deny()` throw an `InvalidArgumentException` when the consent id is unknown or already decided. When the user is back on the authorize URL, this bundle approves the request, or denies it so that League redirects to the client with `access_denied`. Show only what the `ConsentRequest` holds, never names or URLs from the query string. Like this bundle's page, require login on the page in `access_control`, protect the form with a CSRF token, and send `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` and `Cache-Control: no-store`.

### When to use `consent: false`

Use it when your app already resolves League's `AuthorizationRequestResolveEvent` for all its clients. League stops the event at the first listener that approves, denies or sets a response, so with consent on, only one of the two listeners would decide. With `consent: false`, your listener decides for MCP clients too, and it must bind the decision to the request it was shown for. MCP authorize requests without an S256 code challenge are still rejected, also when your consent action forwards to League's authorize controller.

`consent: page` and `consent: auto` are deprecated. Remove `consent: page`, and replace `consent: auto` with `consent: { auto_approve: true }`.

## Clients this bundle creates

CIMD and DCR create League clients through League's client manager, with the class set in `league_oauth2_server.client.classname` (League's `Client` by default). A custom class must keep the `(name, identifier, secret)` constructor of League's `AbstractClient`.

To fill in fields of your own client class on CIMD clients, listen to this bundle's `CimdClientSaveEvent`. It is dispatched right before a CIMD client is saved, and only then: `getClient()` is the client that will be saved, `getClientIdUrl()` the URL of its metadata document, `getDocument()` the fetched document, and `isNew()` tells a new client from a stored one that is updated because its document changed.

```php
use Recranet\McpOauthBundle\Event\CimdClientSaveEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

#[AsEventListener]
final readonly class CimdClientListener
{
    public function __invoke(CimdClientSaveEvent $event): void
    {
        $client = $event->getClient();
        \assert($client instanceof OAuth2Client);
        $client->setMetadataDocumentUrl($event->getClientIdUrl());

        if ($event->isNew()) {
            $client->setScopes(new Scope('mcp'));
        }
    }
}
```

Every time a logged-in user authorizes a CIMD client, after the client is stored, the bundle also dispatches `CimdClientAuthorizeEvent`, also when nothing changed. `getClientIdentifier()` is the stored client's identifier, `getClientIdUrl()` and `getDocument()` are as above. `getDocument()->logoUri` is the document's `logo_uri` when it is an `https` URL on a trusted domain, otherwise `null`; the bundle never fetches it.

League's `PreSaveClientEvent` (`OAuth2Events::PRE_SAVE_CLIENT`) still follows, because League's Doctrine and in-memory client managers dispatch it on every save. It fires for every client, also those of `league:oauth2-server:create-client`, and doesn't tell where a client came from, so prefer `CimdClientSaveEvent` for CIMD clients. DCR clients don't get `CimdClientSaveEvent`; use `PreSaveClientEvent` for them.

This bundle only creates or updates clients for requests that reached League's authorize controller, directly or through a forward from your own consent action, with a logged-in user. Your firewall and `access_control` therefore decide who can make this bundle store a client; an anonymous request is stopped before any metadata document is fetched.

A CIMD client is stored on its first MCP authorize request. When two first requests store it at the same time, the second save fails and that request gets a `503` with `Retry-After: 1`, because a failed save can leave League's persistence unusable for the rest of the request, as Doctrine's closed entity manager does. The metadata document of a CIMD client is cached for 5 minutes. When an authorize request fetches the document again and its `client_name` or `redirect_uris` changed, the stored client gets the new name and redirect URIs, so a redirect URI the client removed is no longer accepted. Nothing else on the client changes. That save dispatches `CimdClientSaveEvent` with `isNew()` false and `PreSaveClientEvent` again, so make your listeners keep the values they should not overwrite. When the document can't be fetched, the request fails with `invalid_client` and the stored client stays as it is.

The token endpoint maps the URL `client_id` to the stored client and never creates or updates one. For a CIMD client that was never authorized, it fails with `invalid_client`.

League also accepts the identifier of a stored CIMD client itself, `LeagueClientSynchronizer::hashClientId()` of its URL, as `client_id`. This bundle can't tell that identifier from the one of any other client, so such a request gets no CIMD checks: the document isn't fetched, `trusted_domains` isn't checked and a localhost port isn't accepted. Turning CIMD off or removing a domain from `trusted_domains` therefore doesn't stop the CIMD clients that are already stored: deactivate them in League too, for example with `league:oauth2-server:update-client <identifier> --deactivate`.

A metadata document can't know the port a native client listens on, so a CIMD client that lists `http://localhost/callback` may authorize with `http://localhost:<port>/callback`, as League already allows for `127.0.0.1` and `[::1]`. Only the port may differ: the scheme must be `http`, the host exactly `localhost`, and the path and query must match. League gets the listed URI on the authorize and token requests, so nothing is saved on the stored client, and your consent page sees the listed URI too. This bundle puts the port back in the `Location` of League's redirect. It keeps the port in the session until then, per client and `code_challenge`, so the authorize request needs both. The authorization code is bound to the listed URI, not to the port; PKCE binds it to the client that asked for it. DCR and other clients keep League's exact match.

## DCR hardening

The register endpoint is public, so it only accepts:

- redirect URIs using `https`, loopback `http` (`127.0.0.1`, `[::1]`, `localhost`) or a scheme listed in `dcr.redirect_uri_schemes`; never `javascript:`, `data:`, `file:`, URIs with a fragment or with user info
- at most 10 redirect URIs of at most 2000 characters each
- a `client_name` of at most 200 characters without control characters
- a `scope` of at most 1000 characters (or 50 entries)
- a request body of at most 16 KB

To rate limit registrations per client IP, install `symfony/rate-limiter`, define a limiter and reference it by name:

```yaml
framework:
    rate_limiter:
        mcp_oauth_register:
            policy: sliding_window
            limit: 10
            interval: '1 hour'

mcp_oauth:
    dcr:
        rate_limiter: mcp_oauth_register
```

Over the limit, the endpoint returns `429` with a `Retry-After` header. The limiter keys on `Request::getClientIp()`, so configure Symfony `trusted_proxies` behind a reverse proxy; otherwise every client shares the proxy IP.

## DCR client authentication

The deprecated DCR endpoint accepts both public and confidential clients (both must send an S256 `code_challenge` on MCP authorize requests):

- `token_endpoint_auth_method: none` creates a public PKCE client
- `token_endpoint_auth_method: client_secret_basic` or `client_secret_post` creates a confidential client and returns `client_secret` once in the registration response

League stores a password hash while the DCR response still returns the plain secret required by the client. League does not bind a client to one method: the token endpoint reads the secret from the `Authorization: Basic` header or from the request body, so both methods work for every confidential client.

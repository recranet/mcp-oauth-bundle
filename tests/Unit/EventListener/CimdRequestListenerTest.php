<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataResolver;
use Recranet\McpOauthBundle\EventListener\CimdRequestListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\InMemoryClientManager;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class CimdRequestListenerTest extends TestCase
{
    private const URL = 'https://claude.ai/oauth/client-metadata.json';

    private InMemoryClientManager $clients;
    private ArrayAdapter $cache;

    protected function setUp(): void
    {
        $this->clients = new InMemoryClientManager();
        $this->cache = new ArrayAdapter();
    }

    public function testRewritesHttpsClientIdOnMcpAuthorize(): void
    {
        $request = $this->authorize();
        $event = $this->event($request);

        $this->listener([$this->document('Claude', ['https://claude.ai/callback'])])($event);

        self::assertNull($this->rejection($event));
        self::assertSame(LeagueClientSynchronizer::hashClientId(self::URL), $request->query->get('client_id'));
        self::assertSame(self::URL, $request->attributes->get('mcp_oauth.original_client_id'));
        self::assertSame('Claude', $request->attributes->get('mcp_oauth.client_name'));
        self::assertNotNull($this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
    }

    public function testIgnoresOpaqueClientId(): void
    {
        $request = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => 'already-registered',
        ]);

        $this->listener([])($this->event($request));

        self::assertSame('already-registered', $request->query->get('client_id'));
    }

    public function testCreatesNoClientForAnAnonymousUser(): void
    {
        $http = new MockHttpClient([$this->document('Claude', ['https://claude.ai/callback'])]);

        try {
            $this->listener($http, loggedIn: false)($this->event($this->authorize()));
            self::fail('An anonymous authorize request must not create a CIMD client.');
        } catch (AccessDeniedException) {
        }

        self::assertSame(0, $http->getRequestsCount());
        self::assertNull($this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
    }

    public function testCreatesTheClientWhenAnAppForwardsToLeague(): void
    {
        $this->listener([$this->document('Claude', ['https://claude.ai/callback'])])($this->event($this->authorize(), HttpKernelInterface::SUB_REQUEST));

        self::assertNotNull($this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
    }

    public function testIgnoresRequestsForOtherControllers(): void
    {
        $request = Request::create('https://mcp.example.test/oauth2/authorize', 'GET', ['resource' => 'https://mcp.example.test/_mcp', 'client_id' => self::URL]);
        $request->attributes->set('_controller', 'app.login_controller');

        $this->listener([], loggedIn: false)($this->event($request));

        self::assertSame(self::URL, $request->query->get('client_id'));
        self::assertNull($this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
    }

    public function testLeavesRequestsWithoutMcpResourceAlone(): void
    {
        $listener = $this->listener([$this->document('Claude', ['https://claude.ai/callback'])]);
        $listener($this->event($this->authorize()));
        $authorize = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', ['scope' => 'mcp', 'client_id' => self::URL]);
        $token = LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', ['grant_type' => 'refresh_token', 'scope' => 'mcp', 'client_id' => self::URL]);

        $listener($this->event($authorize));
        $listener($this->event($token));

        self::assertSame(self::URL, $authorize->query->get('client_id'));
        self::assertSame(self::URL, $token->request->get('client_id'));
    }

    public function testTokenMapsTheClientIdToTheStoredClient(): void
    {
        $listener = $this->listener([$this->document('Claude', ['https://claude.ai/callback'])]);
        $listener($this->event($this->authorize()));

        $request = $this->token();
        $event = $this->event($request);
        $listener($event);

        self::assertNull($this->rejection($event));
        self::assertSame(LeagueClientSynchronizer::hashClientId(self::URL), $request->request->get('client_id'));
    }

    public function testTokenNeverCreatesAClient(): void
    {
        $http = new MockHttpClient([$this->document('Claude', ['https://claude.ai/callback'])]);
        $event = $this->event($this->token());

        $this->listener($http, loggedIn: false)($event);

        $rejection = $this->rejection($event);
        self::assertNotNull($rejection);
        self::assertSame(400, $rejection->getStatusCode());
        self::assertStringContainsString('"error":"invalid_client"', (string) $rejection->getContent());
        self::assertSame(0, $http->getRequestsCount());
        self::assertNull($this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
    }

    public function testTokenDoesNotUpdateTheStoredClient(): void
    {
        $listener = $this->listener([
            $this->document('Claude', ['https://claude.ai/callback']),
            $this->document('Claude Desktop', ['https://claude.ai/other-callback']),
        ]);
        $listener($this->event($this->authorize()));

        $this->cache->clear();
        $listener($this->event($this->token()));

        $client = $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL));
        self::assertNotNull($client);
        self::assertSame('Claude', $client->getName());
        self::assertSame(['https://claude.ai/callback'], array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris()));
    }

    public function testUpdatesTheStoredClientWhenTheDocumentChanges(): void
    {
        $listener = $this->listener([
            $this->document('Claude', ['https://claude.ai/callback', 'https://claude.ai/old-callback']),
            $this->document('Claude Desktop', ['https://claude.ai/callback']),
        ]);

        $listener($this->event($this->authorize()));
        $client = $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL));
        self::assertNotNull($client);
        $client->setScopes(new Scope('items:read'));
        $client->setGrants(new Grant('authorization_code'));

        $listener($this->event($this->authorize()));
        self::assertSame('Claude', $client->getName());

        $this->cache->clear();
        $listener($this->event($this->authorize()));

        self::assertSame($client, $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL)));
        self::assertSame('Claude Desktop', $client->getName());
        self::assertSame(['https://claude.ai/callback'], array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris()));
        self::assertSame(['items:read'], array_map(static fn (Scope $scope): string => (string) $scope, $client->getScopes()));
        self::assertSame(['authorization_code'], array_map(static fn (Grant $grant): string => (string) $grant, $client->getGrants()));
    }

    public function testKeepsTheStoredClientWhenARefetchFails(): void
    {
        $listener = $this->listener([
            $this->document('Claude', ['https://claude.ai/callback']),
            new MockResponse('', ['http_code' => 500]),
        ]);

        $listener($this->event($this->authorize()));
        $this->cache->clear();
        $event = $this->event($this->authorize());
        $listener($event);

        self::assertSame(400, $this->rejection($event)?->getStatusCode());
        $client = $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL));
        self::assertNotNull($client);
        self::assertSame('Claude', $client->getName());
        self::assertSame(['https://claude.ai/callback'], array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris()));
    }

    /**
     * @param MockHttpClient|list<MockResponse> $responses
     */
    private function listener(MockHttpClient|array $responses, bool $loggedIn = true): CimdRequestListener
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            cimdEnabled: true,
            trustedDomains: ['claude.ai'],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();
        $guard = new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);
        $http = $responses instanceof MockHttpClient ? $responses : new MockHttpClient($responses);
        $resolver = new ClientIdMetadataResolver($http, $this->cache, $settings);
        $security = self::createStub(Security::class);
        $security->method('getUser')->willReturn($loggedIn ? new InMemoryUser('user', null) : null);

        return new CimdRequestListener($settings, $resolver, $guard, $security, new LeagueClientSynchronizer($settings, new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $this->clients));
    }

    /**
     * @param list<string> $redirectUris
     */
    private function document(string $name, array $redirectUris): MockResponse
    {
        return new MockResponse(json_encode([
            'client_id' => self::URL,
            'client_name' => $name,
            'redirect_uris' => $redirectUris,
        ], \JSON_THROW_ON_ERROR));
    }

    private function authorize(): Request
    {
        return LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => self::URL,
        ]);
    }

    private function token(): Request
    {
        return LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'grant_type' => 'authorization_code',
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => self::URL,
        ]);
    }

    private function event(Request $request, int $requestType = HttpKernelInterface::MAIN_REQUEST): ControllerEvent
    {
        return new ControllerEvent(
            self::createStub(HttpKernelInterface::class),
            static fn (): Response => new Response('league'),
            $request,
            $requestType,
        );
    }

    private function rejection(ControllerEvent $event): ?Response
    {
        $response = ($event->getController())();
        \assert($response instanceof Response);

        return 'league' === $response->getContent() ? null : $response;
    }
}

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
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class CimdRequestListenerTest extends TestCase
{
    public function testRewritesHttpsClientIdOnMcpAuthorize(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $request = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => $url,
        ]);
        $event = $this->event($request);
        $this->listener($url)->__invoke($event);

        self::assertNull($event->getResponse());
        self::assertSame(LeagueClientSynchronizer::hashClientId($url), $request->query->get('client_id'));
        self::assertSame($url, $request->attributes->get('mcp_oauth.original_client_id'));
        self::assertSame('Claude', $request->attributes->get('mcp_oauth.client_name'));
    }

    public function testIgnoresOpaqueClientId(): void
    {
        $request = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => 'already-registered',
        ]);
        $this->listener('https://claude.ai/oauth/client-metadata.json')->__invoke($this->event($request));

        self::assertSame('already-registered', $request->query->get('client_id'));
    }

    public function testUpdatesTheStoredClientWhenTheDocumentChanges(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $cache = new ArrayAdapter();
        $clients = new InMemoryClientManager();
        $listener = $this->synchronizingListener($cache, $clients, [
            $this->document($url, 'Claude', ['https://claude.ai/callback', 'https://claude.ai/old-callback']),
            $this->document($url, 'Claude Desktop', ['https://claude.ai/callback']),
        ]);

        $listener($this->event($this->cimdAuthorize($url)));
        $client = $clients->find(LeagueClientSynchronizer::hashClientId($url));
        self::assertNotNull($client);
        $client->setScopes(new Scope('items:read'));
        $client->setGrants(new Grant('authorization_code'));

        $listener($this->event($this->cimdAuthorize($url)));
        self::assertSame('Claude', $client->getName());

        $cache->clear();
        $listener($this->event($this->cimdAuthorize($url)));

        self::assertSame($client, $clients->find(LeagueClientSynchronizer::hashClientId($url)));
        self::assertSame('Claude Desktop', $client->getName());
        self::assertSame(['https://claude.ai/callback'], array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris()));
        self::assertSame(['items:read'], array_map(static fn (Scope $scope): string => (string) $scope, $client->getScopes()));
        self::assertSame(['authorization_code'], array_map(static fn (Grant $grant): string => (string) $grant, $client->getGrants()));
    }

    public function testKeepsTheStoredClientWhenARefetchFails(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $cache = new ArrayAdapter();
        $clients = new InMemoryClientManager();
        $listener = $this->synchronizingListener($cache, $clients, [
            $this->document($url, 'Claude', ['https://claude.ai/callback']),
            new MockResponse('', ['http_code' => 500]),
        ]);

        $listener($this->event($this->cimdAuthorize($url)));
        $cache->clear();
        $event = $this->event($this->cimdAuthorize($url));
        $listener($event);

        self::assertSame(400, $event->getResponse()?->getStatusCode());
        $client = $clients->find(LeagueClientSynchronizer::hashClientId($url));
        self::assertNotNull($client);
        self::assertSame('Claude', $client->getName());
        self::assertSame(['https://claude.ai/callback'], array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris()));
    }

    /**
     * @param list<MockResponse> $responses
     */
    private function synchronizingListener(ArrayAdapter $cache, InMemoryClientManager $clients, array $responses): CimdRequestListener
    {
        $settings = $this->settings();
        $canonical = new CanonicalResourceUri();
        $guard = new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);
        $resolver = new ClientIdMetadataResolver(new MockHttpClient($responses), $cache, $settings);

        return new CimdRequestListener($settings, $resolver, $guard, new LeagueClientSynchronizer($settings, $clients));
    }

    /**
     * @param list<string> $redirectUris
     */
    private function document(string $url, string $name, array $redirectUris): MockResponse
    {
        return new MockResponse(json_encode([
            'client_id' => $url,
            'client_name' => $name,
            'redirect_uris' => $redirectUris,
        ], \JSON_THROW_ON_ERROR));
    }

    private function cimdAuthorize(string $url): Request
    {
        return LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => $url,
        ]);
    }

    private function listener(string $metadataUrl): CimdRequestListener
    {
        $settings = $this->settings();
        $canonical = new CanonicalResourceUri();
        $guard = new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);
        $http = new MockHttpClient([
            new MockResponse(json_encode([
                'client_id' => $metadataUrl,
                'client_name' => 'Claude',
                'redirect_uris' => ['https://claude.ai/callback'],
            ], \JSON_THROW_ON_ERROR)),
        ]);
        $resolver = new ClientIdMetadataResolver($http, new ArrayAdapter(), $settings);

        return new CimdRequestListener($settings, $resolver, $guard);
    }

    private function event(Request $request): RequestEvent
    {
        return new RequestEvent(
            $this->createMock(HttpKernelInterface::class),
            $request,
            HttpKernelInterface::MAIN_REQUEST,
        );
    }

    private function settings(): McpOauthSettings
    {
        return new McpOauthSettings(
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
    }
}

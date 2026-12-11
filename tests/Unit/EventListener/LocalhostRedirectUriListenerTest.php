<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataResolver;
use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Recranet\McpOauthBundle\EventListener\CimdRequestListener;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\EventListener\IssuerParameterListener;
use Recranet\McpOauthBundle\EventListener\LocalhostRedirectUriListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\InMemoryClientManager;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class LocalhostRedirectUriListenerTest extends TestCase
{
    private const URL = 'https://claude.ai/oauth/claude-code-client-metadata';
    private const LISTED_URIS = ['http://localhost/callback', 'http://127.0.0.1/callback', 'http://localhost/hook?app=1'];
    private const ISS = 'iss=https%3A%2F%2Fmcp.example.test';

    private InMemoryClientManager $clients;
    private Session $session;
    private McpRequestGuard $guard;
    private CimdRequestListener $cimdListener;
    private LocalhostRedirectUriListener $listener;
    private IssuerParameterListener $issuerListener;

    protected function setUp(): void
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
        $issuerResolver = new IssuerResolver($settings, $canonical);
        $guard = new McpRequestGuard($settings, $issuerResolver, $canonical);
        $this->guard = $guard;
        $http = new MockHttpClient(static fn (): MockResponse => new MockResponse(json_encode([
            'client_id' => self::URL,
            'client_name' => 'Claude Code',
            'redirect_uris' => self::LISTED_URIS,
        ], \JSON_THROW_ON_ERROR)));
        $security = self::createStub(Security::class);
        $security->method('getUser')->willReturn(new InMemoryUser('user', null));

        $this->clients = new InMemoryClientManager();
        $this->session = new Session(new MockArraySessionStorage());
        $this->cimdListener = new CimdRequestListener(
            $settings,
            new ClientIdMetadataResolver($http, new ArrayAdapter(), $settings),
            $guard,
            $security,
            new LeagueClientSynchronizer($settings, new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $this->clients),
        );
        $this->listener = new LocalhostRedirectUriListener($guard);
        $this->issuerListener = new IssuerParameterListener($settings, $issuerResolver, $guard);
    }

    public function testLeagueGetsTheListedUriAndTheRedirectGetsThePortBack(): void
    {
        $request = $this->authorize('http://localhost:57121/callback');

        $this->beforeLeague($request);

        self::assertSame('http://localhost/callback', $request->query->get('redirect_uri'));
        self::assertTrue($this->leagueAccepts($request));
        self::assertSame(self::LISTED_URIS, $this->storedRedirectUris());
        self::assertSame(
            'http://localhost:57121/callback?code=abc&state=xyz&'.self::ISS,
            $this->afterLeague($request, 'http://localhost/callback?code=abc&state=xyz'),
        );
    }

    public function testPutsThePortBackOnAnErrorRedirect(): void
    {
        $request = $this->authorize('http://localhost:57121/callback');

        $this->beforeLeague($request);

        self::assertSame(
            'http://localhost:57121/callback?state=xyz&error=access_denied&'.self::ISS,
            $this->afterLeague($request, 'http://localhost/callback?state=xyz&error=access_denied'),
        );
    }

    public function testPutsThePortBackInAListedUriWithAQuery(): void
    {
        $request = $this->authorize('http://localhost:57121/hook?app=1');

        $this->beforeLeague($request);

        self::assertSame('http://localhost/hook?app=1', $request->query->get('redirect_uri'));
        self::assertSame(
            'http://localhost:57121/hook?app=1&code=abc&'.self::ISS,
            $this->afterLeague($request, 'http://localhost/hook?app=1&code=abc'),
        );
    }

    public function testAcceptsAPortWhenAnAppForwardsToLeague(): void
    {
        $request = $this->authorize('http://localhost:57121/callback');

        $this->beforeLeague($request, HttpKernelInterface::SUB_REQUEST);

        self::assertTrue($this->leagueAccepts($request));
        self::assertSame(
            'http://localhost:57121/callback?code=abc&'.self::ISS,
            $this->afterLeague($request, 'http://localhost/callback?code=abc', HttpKernelInterface::SUB_REQUEST),
        );
    }

    public function testPutsThePortBackWhenAnAppForwardsTheListedUriAfterItsConsentPage(): void
    {
        $this->beforeLeague($this->authorize('http://localhost:57121/callback'));
        $forwarded = $this->authorize('http://localhost/callback');

        $this->beforeLeague($forwarded, HttpKernelInterface::SUB_REQUEST);

        self::assertSame(
            'http://localhost:57121/callback?code=abc&'.self::ISS,
            $this->afterLeague($forwarded, 'http://localhost/callback?code=abc', HttpKernelInterface::SUB_REQUEST),
        );
    }

    public function testPutsThePortBackWhenAConsentPageReturnsWithTheStoredClientId(): void
    {
        $this->beforeLeague($this->authorize('http://localhost:57121/callback'));
        $returned = $this->authorize('http://localhost/callback', clientId: LeagueClientSynchronizer::hashClientId(self::URL));

        $this->beforeLeague($returned);

        self::assertSame(
            'http://localhost:57121/callback?code=abc&'.self::ISS,
            $this->afterLeague($returned, 'http://localhost/callback?code=abc'),
        );
    }

    public function testPutsThePortBackWhenTheBundleConsentPageSendsTheUserBack(): void
    {
        $requestStack = new RequestStack();
        $urlGenerator = self::createStub(UrlGeneratorInterface::class);
        $urlGenerator->method('generate')->willReturnCallback(static fn (string $route, array $parameters): string => '/'.$route.'?'.http_build_query($parameters));
        $consentDecisions = new ConsentDecisions($requestStack, $urlGenerator);
        $consentListener = new ConsentListener($requestStack, $this->guard, $consentDecisions, new PageConsentEntryPoint($urlGenerator), false);
        $first = $this->authorize('http://localhost:57121/callback');
        $requestStack->push($first);
        $this->beforeLeague($first);
        $opened = $this->resolveEvent($first);
        $consentListener($opened);
        parse_str((string) parse_url((string) $opened->getResponse()?->headers->get('Location'), \PHP_URL_QUERY), $consentQuery);

        $authorizeUrl = $consentDecisions->approve((string) $consentQuery['consent_id'])->authorizeUrl;
        parse_str((string) parse_url($authorizeUrl, \PHP_URL_QUERY), $query);
        $returned = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize?'.http_build_query($query));
        $returned->setSession($this->session);
        $requestStack->push($returned);
        $this->beforeLeague($returned);
        $resolved = $this->resolveEvent($returned);
        $consentListener($resolved);

        self::assertSame(self::URL, $query['client_id']);
        self::assertSame('http://localhost:57121/callback', $query['redirect_uri']);
        self::assertTrue($resolved->getAuthorizationResolution());
        self::assertNull($resolved->getResponse());
        self::assertSame(
            'http://localhost:57121/callback?code=abc&'.self::ISS,
            $this->afterLeague($returned, 'http://localhost/callback?code=abc'),
        );
    }

    public function testKeepsThePortsOfTwoLoginsApart(): void
    {
        $first = $this->authorize('http://localhost:57121/callback', 'challenge-a');
        $second = $this->authorize('http://localhost:60000/callback', 'challenge-b');

        $this->beforeLeague($first);
        $this->beforeLeague($second);

        self::assertStringStartsWith('http://localhost:57121/callback?code=abc', $this->afterLeague($first, 'http://localhost/callback?code=abc'));
        self::assertStringStartsWith('http://localhost:60000/callback?code=def', $this->afterLeague($second, 'http://localhost/callback?code=def'));
    }

    public function testForgetsThePortAfterTheRedirect(): void
    {
        $request = $this->authorize('http://localhost:57121/callback');
        $this->beforeLeague($request);
        $this->afterLeague($request, 'http://localhost/callback?code=abc');

        self::assertSame([], $this->session->get('mcp_oauth.localhost_redirect_uris'));
        self::assertStringStartsWith('http://localhost/callback?code=def', $this->afterLeague($request, 'http://localhost/callback?code=def'));
    }

    #[DataProvider('otherRedirects')]
    public function testLeavesOtherRedirectsAlone(string $location): void
    {
        $request = $this->authorize('http://localhost:57121/callback');
        $this->beforeLeague($request);
        $response = new Response('', 302, ['Location' => $location]);

        $this->listener->restorePort(new ResponseEvent(self::createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $response));

        self::assertSame($location, $response->headers->get('Location'));
        self::assertStringStartsWith('http://localhost:57121/callback?code=abc', $this->afterLeague($request, 'http://localhost/callback?code=abc'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function otherRedirects(): iterable
    {
        yield 'consent page' => ['/oauth2/consent?consent_id=1'];
        yield 'consent page on localhost' => ['http://localhost/oauth2/consent?consent_id=1'];
        yield 'longer path' => ['http://localhost/callback2?code=abc'];
        yield 'other host' => ['http://localhost.evil.example/callback?code=abc'];
    }

    #[DataProvider('redirectUrisThatAreNotALocalhostPort')]
    public function testOnlyAcceptsAnotherPortOnLocalhost(string $redirectUri): void
    {
        $request = $this->authorize($redirectUri);

        $this->beforeLeague($request);

        self::assertSame($redirectUri, $request->query->get('redirect_uri'));
        self::assertFalse($this->leagueAccepts($request));
        self::assertFalse($this->session->has('mcp_oauth.localhost_redirect_uris'));
    }

    #[DataProvider('redirectUrisThatAreNotALocalhostPort')]
    public function testTokenOnlyAcceptsAnotherPortOnLocalhost(string $redirectUri): void
    {
        $this->beforeLeague($this->authorize('http://localhost:57121/callback'));
        $request = $this->token($redirectUri);

        $this->beforeLeague($request);

        self::assertSame($redirectUri, $request->request->get('redirect_uri'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function redirectUrisThatAreNotALocalhostPort(): iterable
    {
        yield 'wrong path' => ['http://localhost:57121/other'];
        yield 'https' => ['https://localhost:57121/callback'];
        yield 'extra query' => ['http://localhost:57121/callback?next=1'];
        yield 'user info' => ['http://localhost:1@evil.example/callback'];
        yield 'other host' => ['http://localhost.evil.example:57121/callback'];
        yield 'six digits' => ['http://localhost:571210/callback'];
        yield 'no port number' => ['http://localhost:/callback'];
    }

    public function testLeavesLoopbackIpRedirectUrisToLeague(): void
    {
        $request = $this->authorize('http://127.0.0.1:57121/callback');

        $this->beforeLeague($request);

        self::assertSame('http://127.0.0.1:57121/callback', $request->query->get('redirect_uri'));
        self::assertTrue($this->leagueAccepts($request));
        self::assertSame(
            'http://127.0.0.1:57121/callback?code=abc&'.self::ISS,
            $this->afterLeague($request, 'http://127.0.0.1:57121/callback?code=abc'),
        );
    }

    public function testLeavesClientsThatAreNotCimdAlone(): void
    {
        $client = new Client('Registered', 'registered-client', null);
        $client->setRedirectUris(new RedirectUri('http://localhost/callback'));
        $this->clients->save($client);
        $this->beforeLeague($this->authorize('http://localhost:57121/callback'));
        $withPort = $this->authorize('http://localhost:57121/callback', clientId: 'registered-client');
        $listed = $this->authorize('http://localhost/callback', clientId: 'registered-client');

        $this->beforeLeague($withPort);
        $this->beforeLeague($listed);

        self::assertSame('http://localhost:57121/callback', $withPort->query->get('redirect_uri'));
        self::assertSame(
            'http://localhost/callback?code=abc&'.self::ISS,
            $this->afterLeague($listed, 'http://localhost/callback?code=abc'),
        );
    }

    public function testNeedsACodeChallengeToTellLoginsApart(): void
    {
        $request = $this->authorize('http://localhost:57121/callback', null);

        $this->beforeLeague($request);

        self::assertSame('http://localhost:57121/callback', $request->query->get('redirect_uri'));
    }

    public function testNeedsASessionToRememberThePort(): void
    {
        $request = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', [
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => self::URL,
            'redirect_uri' => 'http://localhost:57121/callback',
            'code_challenge' => 'challenge-a',
        ]);

        $this->beforeLeague($request);

        self::assertSame('http://localhost:57121/callback', $request->query->get('redirect_uri'));
    }

    public function testTokenRequestGetsTheListedUri(): void
    {
        $this->beforeLeague($this->authorize('http://localhost:57121/callback'));
        $request = $this->token('http://localhost:57121/callback');

        $this->beforeLeague($request);

        self::assertSame('http://localhost/callback', $request->request->get('redirect_uri'));
        self::assertSame(LeagueClientSynchronizer::hashClientId(self::URL), $request->request->get('client_id'));
    }

    public function testTokenRequestOfAClientThatIsNotCimdIsLeftAlone(): void
    {
        $request = $this->token('http://localhost:57121/callback', 'registered-client');

        $this->beforeLeague($request);

        self::assertSame('http://localhost:57121/callback', $request->request->get('redirect_uri'));
    }

    private function authorize(string $redirectUri, ?string $codeChallenge = 'challenge-a', string $clientId = self::URL): Request
    {
        $request = LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize', 'GET', array_filter([
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'code_challenge' => $codeChallenge,
        ]));
        $request->setSession($this->session);

        return $request;
    }

    private function token(string $redirectUri, string $clientId = self::URL): Request
    {
        return LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'grant_type' => 'authorization_code',
            'resource' => 'https://mcp.example.test/_mcp',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
        ]);
    }

    private function beforeLeague(Request $request, int $requestType = HttpKernelInterface::MAIN_REQUEST): void
    {
        $event = new ControllerEvent(
            self::createStub(HttpKernelInterface::class),
            static fn (): Response => new Response('league'),
            $request,
            $requestType,
        );

        ($this->cimdListener)($event);
        $this->listener->removePort($event);
    }

    private function afterLeague(Request $request, string $location, int $requestType = HttpKernelInterface::MAIN_REQUEST): string
    {
        $event = new ResponseEvent(
            self::createStub(HttpKernelInterface::class),
            $request,
            $requestType,
            new Response('', 302, ['Location' => $location]),
        );

        $this->listener->restorePort($event);
        ($this->issuerListener)($event);

        return (string) $event->getResponse()->headers->get('Location');
    }

    private function resolveEvent(Request $request): AuthorizationRequestResolveEvent
    {
        $client = $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL));
        self::assertNotNull($client);
        $authorizationRequest = new AuthorizationRequest();
        $authorizationRequest->setRedirectUri((string) $request->query->get('redirect_uri'));

        return new AuthorizationRequestResolveEvent($authorizationRequest, [new Scope('mcp')], $client, new InMemoryUser('user', null));
    }

    private function leagueAccepts(Request $request): bool
    {
        return (new RedirectUriValidator($this->storedRedirectUris()))->validateRedirectUri((string) $request->query->get('redirect_uri'));
    }

    /**
     * @return list<string>
     */
    private function storedRedirectUris(): array
    {
        $client = $this->clients->find(LeagueClientSynchronizer::hashClientId(self::URL));
        self::assertNotNull($client);

        return array_map(strval(...), $client->getRedirectUris());
    }
}

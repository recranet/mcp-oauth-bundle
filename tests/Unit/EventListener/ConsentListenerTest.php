<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\Consent\ConsentRequest;
use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class ConsentListenerTest extends TestCase
{
    private const AUTHORIZE_URL = 'https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&response_type=code&resource=https%3A%2F%2Fmcp.example.test%2F_mcp';

    private Session $session;
    private RequestStack $requestStack;
    private UrlGeneratorInterface $urlGenerator;
    private ConsentDecisions $consentDecisions;

    protected function setUp(): void
    {
        $this->session = new Session(new MockArraySessionStorage());
        $this->requestStack = new RequestStack();
        $urlGenerator = self::createStub(UrlGeneratorInterface::class);
        $urlGenerator->method('generate')->willReturnCallback(static fn (string $route, array $parameters): string => match ($route) {
            'oauth2_authorize' => '/oauth2/authorize?'.http_build_query($parameters),
            'mcp_oauth_consent' => '/oauth2/consent?'.http_build_query($parameters),
            default => throw new \LogicException($route),
        });
        $this->urlGenerator = $urlGenerator;
        $this->consentDecisions = new ConsentDecisions($this->requestStack, $urlGenerator);
    }

    public function testStartsTheEntryPointWithTheConsentRequest(): void
    {
        $entryPoint = new class implements ConsentEntryPointInterface {
            public ?ConsentRequest $consent = null;

            public function start(Request $request, ConsentRequest $consent): Response
            {
                $this->consent = $consent;

                return new Response('app consent page');
            }
        };
        $event = $this->event([new Scope('mcp')]);

        $this->authorize(self::AUTHORIZE_URL, $event, $entryPoint);

        self::assertSame('app consent page', $event->getResponse()?->getContent());
        self::assertFalse($event->getAuthorizationResolution());
        $consent = $entryPoint->consent;
        self::assertNotNull($consent);
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $consent->id);
        self::assertSame('legit', $consent->clientId);
        self::assertSame('Claude', $consent->clientName);
        self::assertSame(['mcp'], $consent->scopes);
        self::assertSame('https://claude.ai/cb', $consent->redirectUri);
        self::assertSame('/oauth2/authorize?client_id=legit&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&resource=https%3A%2F%2Fmcp.example.test%2F_mcp&response_type=code&scope=mcp', $consent->authorizeUrl);
    }

    public function testDefaultEntryPointRedirectsToTheConsentPageWithOnlyAnOpaqueId(): void
    {
        $event = $this->authorize(self::AUTHORIZE_URL);

        $response = $event->getResponse();
        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertMatchesRegularExpression('#^/oauth2/consent\?consent_id=[0-9a-f]{32}$#', (string) $response->headers->get('Location'));
    }

    public function testApprovesOnlyTheAuthorizeRequestThatWasConsented(): void
    {
        $this->consentDecisions->approve($this->consentId($this->authorize(self::AUTHORIZE_URL)));

        $event = $this->authorize(self::AUTHORIZE_URL);

        self::assertTrue($event->getAuthorizationResolution());
        self::assertNull($event->getResponse());
        self::assertFalse($this->session->has(ConsentDecisions::DECISION_SESSION_KEY));
    }

    public function testDeniesTheAuthorizeRequestThatWasDenied(): void
    {
        $this->consentDecisions->deny($this->consentId($this->authorize(self::AUTHORIZE_URL)));

        $event = $this->authorize(self::AUTHORIZE_URL);

        self::assertFalse($event->getAuthorizationResolution());
        self::assertNull($event->getResponse());
        self::assertTrue($event->isPropagationStopped());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function tamperedParameters(): iterable
    {
        yield 'state' => ['state', 'attacker-state'];
        yield 'code_challenge' => ['code_challenge', 'attacker-challenge'];
        yield 'redirect_uri' => ['redirect_uri', 'https://evil.example/cb'];
    }

    #[DataProvider('tamperedParameters')]
    public function testApprovalIsBoundToEveryAuthorizeParameter(string $parameter, string $value): void
    {
        $approved = [
            'client_id' => 'legit',
            'code_challenge' => 'legit-challenge',
            'redirect_uri' => 'https://claude.ai/cb',
            'resource' => 'https://mcp.example.test/_mcp',
            'response_type' => 'code',
            'scope' => 'mcp',
            'state' => 'legit-state',
        ];
        $this->consentDecisions->approve($this->consentId($this->authorize('https://mcp.example.test/oauth2/authorize?'.http_build_query($approved))));

        $event = $this->authorize('https://mcp.example.test/oauth2/authorize?'.http_build_query([$parameter => $value] + $approved));

        self::assertFalse($event->getAuthorizationResolution());
        self::assertInstanceOf(RedirectResponse::class, $event->getResponse());
    }

    public function testApprovalIsUsedOnlyOnce(): void
    {
        $this->consentDecisions->approve($this->consentId($this->authorize(self::AUTHORIZE_URL)));

        $first = $this->authorize(self::AUTHORIZE_URL);
        $second = $this->authorize(self::AUTHORIZE_URL);

        self::assertTrue($first->getAuthorizationResolution());
        self::assertFalse($second->getAuthorizationResolution());
        self::assertInstanceOf(RedirectResponse::class, $second->getResponse());
    }

    public function testApprovalForAnotherRequestIsDiscarded(): void
    {
        $this->consentDecisions->approve($this->consentId($this->authorize(self::AUTHORIZE_URL)));

        $event = $this->authorize('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=evil&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&response_type=code&resource=https%3A%2F%2Fmcp.example.test%2F_mcp');

        self::assertFalse($event->getAuthorizationResolution());
        self::assertInstanceOf(RedirectResponse::class, $event->getResponse());
        self::assertFalse($this->session->has(ConsentDecisions::DECISION_SESSION_KEY));
    }

    public function testNonMcpAuthorizeLeavesTheDecisionAlone(): void
    {
        $this->consentDecisions->approve($this->consentId($this->authorize(self::AUTHORIZE_URL)));

        $event = $this->authorize('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit', $this->event([new Scope('mcp')]));

        self::assertNull($event->getResponse());
        self::assertTrue($this->session->has(ConsentDecisions::DECISION_SESSION_KEY));
    }

    public function testAutoApproveSkipsTheEntryPoint(): void
    {
        $event = $this->authorize(self::AUTHORIZE_URL, autoApprove: true);

        self::assertTrue($event->getAuthorizationResolution());
        self::assertFalse($this->session->has(ConsentDecisions::PENDING_SESSION_KEY));
    }

    public function testFallsBackToTheRegisteredRedirectUri(): void
    {
        $client = new Client('Claude', 'legit', null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/cb'));
        $event = new AuthorizationRequestResolveEvent(new AuthorizationRequest(), [], $client, new InMemoryUser('user', null));

        $this->authorize('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&response_type=code&resource=https%3A%2F%2Fmcp.example.test%2F_mcp', $event);

        self::assertSame('https://claude.ai/cb', $this->consentDecisions->find($this->consentId($event))?->redirectUri);
    }

    private function authorize(string $uri, ?AuthorizationRequestResolveEvent $event = null, ?ConsentEntryPointInterface $entryPoint = null, bool $autoApprove = false): AuthorizationRequestResolveEvent
    {
        $request = Request::create($uri);
        $request->setSession($this->session);
        $this->requestStack->push($request);

        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            loginRoute: 'app_login',
            redirectQueryParam: '_target_path',
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();
        $guard = new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);

        $event ??= $this->event();
        $listener = new ConsentListener(
            $this->requestStack,
            $guard,
            $this->consentDecisions,
            $entryPoint ?? new PageConsentEntryPoint($this->urlGenerator),
            $autoApprove,
        );
        $listener($event);

        return $event;
    }

    /**
     * @param list<Scope> $scopes
     */
    private function event(array $scopes = []): AuthorizationRequestResolveEvent
    {
        $authorizationRequest = new AuthorizationRequest();
        $authorizationRequest->setRedirectUri('https://claude.ai/cb');

        return new AuthorizationRequestResolveEvent(
            $authorizationRequest,
            $scopes,
            new Client('Claude', 'legit', null),
            new InMemoryUser('user', null),
        );
    }

    private function consentId(AuthorizationRequestResolveEvent $event): string
    {
        parse_str((string) parse_url((string) $event->getResponse()?->headers->get('Location'), \PHP_URL_QUERY), $query);
        self::assertIsString($query['consent_id'] ?? null);

        return $query['consent_id'];
    }
}

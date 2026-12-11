<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\Consent;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Recranet\McpOauthBundle\EventListener\CimdRequestListener;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class ConsentDecisionsTest extends TestCase
{
    private Request $request;
    private ConsentDecisions $consentDecisions;

    protected function setUp(): void
    {
        $this->request = Request::create('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&response_type=code');
        $this->request->setSession(new Session(new MockArraySessionStorage()));
        $requestStack = new RequestStack();
        $requestStack->push($this->request);
        $urlGenerator = self::createStub(UrlGeneratorInterface::class);
        $urlGenerator->method('generate')->willReturnCallback(static fn (string $route, array $parameters): string => '/oauth2/authorize?'.http_build_query($parameters));
        $this->consentDecisions = new ConsentDecisions($requestStack, $urlGenerator);
    }

    public function testApprovalRemovesThePendingRequestAndReturnsIt(): void
    {
        $consentId = $this->open();

        $consent = $this->consentDecisions->approve($consentId);

        self::assertSame($consentId, $consent->id);
        self::assertSame('/oauth2/authorize?client_id=legit&response_type=code&scope=mcp', $consent->authorizeUrl);
        self::assertNull($this->consentDecisions->find($consentId));
        self::assertTrue($this->consentDecisions->takeDecision($this->request));
    }

    public function testDenialIsRecordedForTheSameRequest(): void
    {
        $this->consentDecisions->deny($this->open());

        self::assertFalse($this->consentDecisions->takeDecision($this->request));
    }

    public function testUsesTheQueryTheClientSentBeforeCimdRewroteIt(): void
    {
        $sent = ['scope' => 'mcp', 'client_id' => 'https://claude.ai/client', 'redirect_uri' => 'http://localhost:57121/callback', 'response_type' => 'code'];
        $this->request->attributes->set(CimdRequestListener::ORIGINAL_QUERY_ATTRIBUTE, $sent);

        $consent = $this->consentDecisions->approve($this->open());
        $rewritten = Request::create('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&response_type=code');
        $rewritten->setSession($this->request->getSession());

        self::assertSame('/oauth2/authorize?'.http_build_query(['client_id' => 'https://claude.ai/client', 'redirect_uri' => 'http://localhost:57121/callback', 'response_type' => 'code', 'scope' => 'mcp']), $consent->authorizeUrl);
        self::assertNull($this->consentDecisions->takeDecision($rewritten));
    }

    public function testMatchesTheDecisionOnTheQueryTheClientSent(): void
    {
        $sent = ['scope' => 'mcp', 'client_id' => 'https://claude.ai/client', 'redirect_uri' => 'http://localhost:57121/callback', 'response_type' => 'code'];
        $this->request->attributes->set(CimdRequestListener::ORIGINAL_QUERY_ATTRIBUTE, $sent);
        $this->consentDecisions->approve($this->open());
        $returned = Request::create('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&response_type=code');
        $returned->attributes->set(CimdRequestListener::ORIGINAL_QUERY_ATTRIBUTE, array_reverse($sent));
        $returned->setSession($this->request->getSession());

        self::assertTrue($this->consentDecisions->takeDecision($returned));
    }

    public function testRejectsADecisionOnAnUnknownRequest(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->consentDecisions->approve('unknown');
    }

    public function testKeepsAtMostFivePendingRequests(): void
    {
        $first = $this->open();
        for ($i = 0; $i < 5; ++$i) {
            $last = $this->open();
        }

        self::assertNull($this->consentDecisions->find($first));
        self::assertNotNull($this->consentDecisions->find($last));
        self::assertCount(5, (array) $this->request->getSession()->get(ConsentDecisions::PENDING_SESSION_KEY));
    }

    public function testIgnoresPendingRequestsStoredByAnEarlierVersion(): void
    {
        $this->request->getSession()->set(ConsentDecisions::PENDING_SESSION_KEY, [
            'abc' => ['query' => ['scope' => 'mcp'], 'client_name' => 'Claude', 'redirect_host' => 'claude.ai'],
        ]);

        self::assertNull($this->consentDecisions->find('abc'));
    }

    private function open(): string
    {
        $event = new AuthorizationRequestResolveEvent(new AuthorizationRequest(), [], new Client('Claude', 'legit', null), new InMemoryUser('user', null));

        return $this->consentDecisions->open($this->request, $event)->id;
    }
}

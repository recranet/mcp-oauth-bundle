<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\Security\Authentication\Token\OAuth2Token;
use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use PHPUnit\Framework\TestCase;
use Recranet\McpOauthBundle\EventListener\ScopePolicyListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\OAuth\WwwAuthenticateHeader;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class ScopePolicyListenerTest extends TestCase
{
    private const TOOL_CALL = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"}}';

    public function testAnswersAMissingScopeWithInsufficientScope(): void
    {
        $event = $this->dispatch(Request::create('https://mcp.example.test/_mcp', 'POST', content: self::TOOL_CALL));

        $response = $event->getResponse();
        self::assertNotNull($response);
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('', $response->getContent());
        self::assertSame(
            'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp", scope="mcp files:write", error="insufficient_scope"',
            $response->headers->get('WWW-Authenticate'),
        );
    }

    public function testOnlyReadsTheBodyOfAPost(): void
    {
        self::assertNull($this->dispatch(Request::create('https://mcp.example.test/_mcp', 'GET', content: self::TOOL_CALL))->getResponse());
    }

    public function testLeavesOtherPathsAlone(): void
    {
        self::assertNull($this->dispatch(Request::create('https://mcp.example.test/api', 'POST', content: self::TOOL_CALL))->getResponse());
    }

    public function testLeavesSubRequestsAlone(): void
    {
        $request = Request::create('https://mcp.example.test/_mcp', 'POST', content: self::TOOL_CALL);

        self::assertNull($this->dispatch($request, HttpKernelInterface::SUB_REQUEST)->getResponse());
    }

    public function testLeavesOtherTokensToTheFirewall(): void
    {
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken(new InMemoryUser('user', null), 'main'));
        $request = Request::create('https://mcp.example.test/_mcp', 'POST', content: self::TOOL_CALL);

        self::assertNull($this->dispatch($request, tokenStorage: $tokenStorage)->getResponse());
    }

    private function dispatch(Request $request, int $requestType = HttpKernelInterface::MAIN_REQUEST, ?TokenStorage $tokenStorage = null): RequestEvent
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp', 'files:write'],
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: false,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        if (null === $tokenStorage) {
            $tokenStorage = new TokenStorage();
            $tokenStorage->setToken(new OAuth2Token(new InMemoryUser('user', null), 'access-token', 'client', ['mcp'], 'ROLE_OAUTH2_'));
        }
        $canonical = new CanonicalResourceUri();
        $issuerResolver = new IssuerResolver($settings, $canonical);
        $listener = new ScopePolicyListener(
            new ScopePolicy(default: ['mcp'], tools: ['delete_file' => ['files:write']]),
            $tokenStorage,
            new McpRequestGuard($issuerResolver, $canonical),
            $issuerResolver,
            new WwwAuthenticateHeader(),
        );

        $event = new RequestEvent(self::createStub(HttpKernelInterface::class), $request, $requestType);
        $listener($event);

        return $event;
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use Recranet\McpOauthBundle\EventListener\LoginRedirectListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\UserInterface;

final class LoginRedirectListenerTest extends TestCase
{
    private const MCP_AUTHORIZE_URL = 'https://mcp.example.test/oauth2/authorize?resource=https%3A%2F%2Fmcp.example.test%2F_mcp';

    public function testRedirectsAnonymousUserWithDefaultTargetPathParam(): void
    {
        $request = LeagueRequest::authorize(self::MCP_AUTHORIZE_URL);
        $event = $this->event($request);

        $this->listener()->__invoke($event);

        $response = $event->getResponse();
        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertSame(
            '/login?_target_path='.rawurlencode(self::MCP_AUTHORIZE_URL),
            $response->headers->get('Location'),
        );
    }

    public function testUsesConfiguredRedirectQueryParam(): void
    {
        $request = LeagueRequest::authorize(self::MCP_AUTHORIZE_URL);
        $event = $this->event($request);

        $this->listener(redirectQueryParam: 'redirect_to')->__invoke($event);

        $response = $event->getResponse();
        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertSame(
            '/login?redirect_to='.rawurlencode(self::MCP_AUTHORIZE_URL),
            $response->headers->get('Location'),
        );
    }

    public function testLeavesAuthorizeRequestsWithoutMcpResourceAlone(): void
    {
        $event = $this->event(LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize?scope=mcp'));

        $this->listener()->__invoke($event);

        self::assertNull($event->getResponse());
    }

    public function testDoesNotRedirectWhenUserIsAuthenticated(): void
    {
        $request = LeagueRequest::authorize(self::MCP_AUTHORIZE_URL);
        $event = $this->event($request);

        $this->listener(authenticated: true)->__invoke($event);

        self::assertNull($event->getResponse());
    }

    private function listener(string $redirectQueryParam = '_target_path', bool $authenticated = false): LoginRedirectListener
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            loginRoute: 'app_login',
            redirectQueryParam: $redirectQueryParam,
            consent: 'page',
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();
        $guard = new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);

        $security = $this->createMock(Security::class);
        $security->method('getUser')->willReturn($authenticated ? $this->createMock(UserInterface::class) : null);
        $security->method('getFirewallConfig')->willReturn(null);

        $urls = $this->createMock(UrlGeneratorInterface::class);
        $urls->method('generate')->with('app_login')->willReturn('/login');

        return new LoginRedirectListener($settings, $security, $urls, $guard);
    }

    private function event(Request $request): RequestEvent
    {
        return new RequestEvent(
            $this->createMock(HttpKernelInterface::class),
            $request,
            HttpKernelInterface::MAIN_REQUEST,
        );
    }
}

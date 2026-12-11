<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use Recranet\McpOauthBundle\EventListener\IssuerParameterListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AuthorizationResponseIssuer;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class IssuerParameterListenerTest extends TestCase
{
    private const MCP_AUTHORIZE_URL = 'https://mcp.example.test/oauth2/authorize?resource=https://mcp.example.test/_mcp';

    protected function setUp(): void
    {
        Request::setTrustedHosts(['^mcp\\.example\\.test$', '^admin\\.dev\\.frenchfounders\\.com$']);
    }

    protected function tearDown(): void
    {
        Request::setTrustedHosts([]);
    }

    public function testAddsIssToLeagueGenericRedirectResponse(): void
    {
        $response = new Response('', 302, [
            'Location' => 'http://127.0.0.1:6274/oauth/callback?code=abc&state=xyz',
        ]);

        $this->listener()->__invoke($this->event(
            LeagueRequest::authorize('https://admin.dev.frenchfounders.com/oauth2/authorize?resource=https://admin.dev.frenchfounders.com/_mcp'),
            $response,
        ));

        $location = $response->headers->get('Location');
        self::assertNotNull($location);
        self::assertStringContainsString('code=abc', $location);
        self::assertStringContainsString('iss=https%3A%2F%2Fadmin.dev.frenchfounders.com', $location);
        self::assertNotInstanceOf(RedirectResponse::class, $response);
    }

    public function testAlsoUpdatesSymfonyRedirectResponseTarget(): void
    {
        $response = new RedirectResponse('http://127.0.0.1:6274/oauth/callback?code=abc');

        $this->listener()->__invoke($this->event(
            LeagueRequest::authorize(self::MCP_AUTHORIZE_URL),
            $response,
        ));

        self::assertStringContainsString('iss=', $response->getTargetUrl());
        self::assertSame($response->getTargetUrl(), $response->headers->get('Location'));
    }

    public function testDoesNotAddIssToLoginRedirect(): void
    {
        $response = new RedirectResponse('/login?_target_path=%2Foauth2%2Fauthorize');

        $this->listener()->__invoke($this->event(
            LeagueRequest::authorize(self::MCP_AUTHORIZE_URL),
            $response,
        ));

        self::assertSame('/login?_target_path=%2Foauth2%2Fauthorize', $response->headers->get('Location'));
    }

    public function testAddsIssWhenAnAppForwardsToTheAuthorizeController(): void
    {
        $request = Request::create('https://mcp.example.test/oauth2/consent?resource=https://mcp.example.test/_mcp', 'POST');
        $request->attributes->set('_controller', McpRequestGuard::AUTHORIZE_CONTROLLER);
        $response = new Response('', 302, [
            'Location' => 'http://127.0.0.1:6274/oauth/callback?code=abc',
        ]);

        $this->listener()->__invoke($this->event($request, $response, HttpKernelInterface::SUB_REQUEST));

        self::assertStringContainsString('iss=https%3A%2F%2Fmcp.example.test', (string) $response->headers->get('Location'));
    }

    public function testDoesNotAddIssOnTheAppConsentRequestItself(): void
    {
        $response = new Response('', 302, [
            'Location' => 'http://127.0.0.1:6274/oauth/callback?code=abc',
        ]);

        $this->listener()->__invoke($this->event(
            Request::create('https://mcp.example.test/oauth2/consent?resource=https://mcp.example.test/_mcp', 'POST'),
            $response,
        ));

        self::assertSame('http://127.0.0.1:6274/oauth/callback?code=abc', $response->headers->get('Location'));
    }

    public function testDoesNotAddIssWhenRequestIsNotMcp(): void
    {
        $response = new Response('', 302, [
            'Location' => 'http://127.0.0.1:6274/oauth/callback?code=abc',
        ]);

        $this->listener()->__invoke($this->event(
            LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize?scope=mcp'),
            $response,
        ));

        self::assertSame('http://127.0.0.1:6274/oauth/callback?code=abc', $response->headers->get('Location'));
    }

    public function testSkipsWhenIssuerIdentificationIsDisabled(): void
    {
        $response = new Response('', 302, [
            'Location' => 'http://127.0.0.1:6274/oauth/callback?code=abc',
        ]);

        $this->listener(issuerIdentification: false)->__invoke($this->event(
            LeagueRequest::authorize(self::MCP_AUTHORIZE_URL),
            $response,
        ));

        self::assertSame('http://127.0.0.1:6274/oauth/callback?code=abc', $response->headers->get('Location'));
    }

    private function listener(bool $issuerIdentification = true): IssuerParameterListener
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: $issuerIdentification,
            publicBaseUrl: null,
        );
        $canonical = new CanonicalResourceUri();
        $issuerResolver = new IssuerResolver($settings, $canonical);

        return new IssuerParameterListener(
            $settings,
            $issuerResolver,
            new McpRequestGuard($settings, $issuerResolver, $canonical),
            new AuthorizationResponseIssuer(),
        );
    }

    private function event(Request $request, Response $response, int $requestType = HttpKernelInterface::MAIN_REQUEST): ResponseEvent
    {
        return new ResponseEvent(
            $this->createMock(HttpKernelInterface::class),
            $request,
            $requestType,
            $response,
        );
    }
}

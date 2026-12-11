<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class McpRequestGuardTest extends TestCase
{
    public function testResourcePathIsExact(): void
    {
        $guard = $this->guard();

        self::assertTrue($guard->isResourcePath(Request::create('https://mcp.example.test/_mcp')));
        self::assertTrue($guard->isResourcePath(Request::create('https://mcp.example.test/_mcp/')));
        self::assertFalse($guard->isResourcePath(Request::create('https://mcp.example.test/_mcp-admin')));
        self::assertFalse($guard->isResourcePath(Request::create('https://mcp.example.test/login')));
    }

    public function testRecognizesLeagueEndpointsByController(): void
    {
        $guard = $this->guard();

        self::assertTrue($guard->isAuthorizeRequest(LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize')));
        self::assertTrue($guard->isAuthorizeRequest(LeagueRequest::authorize('https://mcp.example.test/api/v2/authorize')));
        self::assertFalse($guard->isAuthorizeRequest(LeagueRequest::token('https://mcp.example.test/oauth2/token')));
        self::assertFalse($guard->isAuthorizeRequest(Request::create('https://mcp.example.test/oauth2/authorize')));
        self::assertTrue($guard->isTokenRequest(LeagueRequest::token('https://mcp.example.test/oauth2/token')));
        self::assertFalse($guard->isTokenRequest(Request::create('https://mcp.example.test/oauth2/token', 'POST')));
    }

    public function testRecognizesAForwardToTheAuthorizeController(): void
    {
        $request = Request::create('https://mcp.example.test/oauth2/consent?resource=https://mcp.example.test/_mcp', 'POST');
        $request->attributes->set('_controller', McpRequestGuard::AUTHORIZE_CONTROLLER);

        self::assertTrue($this->guard()->isMcpAuthorize($request));
    }

    public function testMcpAuthorizeRequiresAMatchingResource(): void
    {
        $guard = $this->guard();

        self::assertTrue($guard->isMcpAuthorize(LeagueRequest::authorize(
            'https://mcp.example.test/oauth2/authorize?resource=https://mcp.example.test/_mcp',
        )));
        self::assertFalse($guard->isMcpAuthorize(LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize')));
        self::assertFalse($guard->isMcpAuthorize(LeagueRequest::authorize('https://mcp.example.test/oauth2/authorize?scope=mcp')));
        self::assertFalse($guard->isMcpAuthorize(LeagueRequest::authorize(
            'https://mcp.example.test/oauth2/authorize?scope=mcp&resource=https://other.example/api',
        )));
    }

    public function testMcpTokenRequiresAMatchingResource(): void
    {
        $guard = $this->guard();

        self::assertTrue($guard->isMcpToken(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://mcp.example.test/_mcp',
        ])));
        self::assertFalse($guard->isMcpToken(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST')));
        self::assertFalse($guard->isMcpToken(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'scope' => 'mcp',
        ])));
    }

    public function testForeignResourceIsNotMcpEvenWithMcpScope(): void
    {
        $request = LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'scope' => 'mcp',
            'resource' => 'https://other.example/api',
        ]);

        self::assertFalse($this->guard()->isMcpToken($request));
    }

    public function testMcpResourceIsTheResourceParameterAsSent(): void
    {
        $guard = $this->guard();

        self::assertSame('https://MCP.example.test/_mcp', $guard->mcpResource(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://MCP.example.test/_mcp',
        ])));
        self::assertNull($guard->mcpResource(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://other.example/api',
        ])));
        self::assertNull($guard->mcpResource(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST')));
    }

    public function testResourcePathMatchesAnyConfiguredHttpPath(): void
    {
        $guard = $this->guard(resourcePaths: ['/_mcp', '/mcp/editors']);

        self::assertTrue($guard->isResourcePath(Request::create('https://mcp.example.test/_mcp')));
        self::assertTrue($guard->isResourcePath(Request::create('https://mcp.example.test/mcp/editors')));
        self::assertFalse($guard->isResourcePath(Request::create('https://mcp.example.test/mcp/public')));
    }

    public function testMcpAuthorizeAcceptsAnyConfiguredResourceUri(): void
    {
        $guard = $this->guard(resourcePaths: ['/_mcp', '/mcp/editors']);

        self::assertTrue($guard->isMcpAuthorize(LeagueRequest::authorize(
            'https://mcp.example.test/oauth2/authorize?resource=https://mcp.example.test/mcp/editors',
        )));
        self::assertFalse($guard->isMcpAuthorize(LeagueRequest::authorize(
            'https://mcp.example.test/oauth2/authorize?resource=https://mcp.example.test/mcp/other',
        )));
    }

    /**
     * @param list<string> $resourcePaths
     */
    private function guard(array $resourcePaths = ['/_mcp']): McpRequestGuard
    {
        $settings = new McpOauthSettings(
            resourcePaths: $resourcePaths,
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            loginRoute: 'app_login',
            redirectQueryParam: '_target_path',
            consent: 'auto',
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();

        return new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical);
    }
}

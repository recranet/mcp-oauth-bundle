<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AccessTokenResourceClaims;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\Tests\Fixtures\LeagueRequest;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\RequestStack;

final class AccessTokenResourceClaimsTest extends TestCase
{
    public function testUsesResourceParameterWhenPresent(): void
    {
        $request = LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://mcp.example.test/_mcp',
        ]);
        $stack = new RequestStack();
        $stack->push($request);

        $claims = $this->factory($stack)->claims();

        self::assertSame('https://mcp.example.test/_mcp', $claims['resource']);
        self::assertSame('https://mcp.example.test/_mcp', $claims['aud']);
        self::assertSame('https://mcp.example.test/_mcp', $request->attributes->get(AccessTokenResourceClaims::REQUEST_ATTRIBUTE));
    }

    public function testReturnsNothingWithoutResourceEvenWithAnMcpScope(): void
    {
        $request = LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'grant_type' => 'refresh_token',
            'scope' => 'mcp',
        ]);
        $stack = new RequestStack();
        $stack->push($request);

        self::assertSame([], $this->factory($stack)->claims());
        self::assertFalse($request->attributes->has(AccessTokenResourceClaims::REQUEST_ATTRIBUTE));
    }

    public function testReturnsNothingForAResourceThatIsNotMcp(): void
    {
        $stack = new RequestStack();
        $stack->push(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://other.example/api',
        ]));

        self::assertSame([], $this->factory($stack)->claims());
    }

    public function testReturnsNothingForUnrelatedTokenRequest(): void
    {
        $stack = new RequestStack();
        $stack->push(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'grant_type' => 'client_credentials',
        ]));

        self::assertSame([], $this->factory($stack)->claims());
    }

    public function testReturnsNothingWhenResourceIndicatorsAreOff(): void
    {
        $stack = new RequestStack();
        $stack->push(LeagueRequest::token('https://mcp.example.test/oauth2/token', 'POST', [
            'resource' => 'https://mcp.example.test/_mcp',
        ]));

        $claims = $this->factory($stack, resourceIndicators: false)->claims();

        self::assertSame([], $claims);
    }

    private function factory(RequestStack $stack, bool $resourceIndicators = true): AccessTokenResourceClaims
    {
        $settings = new McpOauthSettings(
            ['/_mcp'],
            '/oauth2',
            ['mcp'],
            'app_login',
            '_target_path',
            'page',
            true,
            ['claude.ai'],
            true,
            $resourceIndicators,
            true,
            'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();

        return new AccessTokenResourceClaims(
            $settings,
            $stack,
            new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical),
        );
    }
}

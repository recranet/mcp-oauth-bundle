<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class IssuerResolverTest extends TestCase
{
    protected function tearDown(): void
    {
        Request::setTrustedHosts([]);
    }

    public function testIssuerFailsWithoutPublicBaseUrlNorTrustedHosts(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Set "mcp_oauth.public_base_url"');

        $this->resolver(['/_mcp'], null)->issuer(Request::create('https://evil.example/.well-known/oauth-protected-resource'));
    }

    public function testIssuerUsesTheTrustedHostWithoutPublicBaseUrl(): void
    {
        Request::setTrustedHosts(['^mcp\\.example\\.test$']);

        self::assertSame('https://mcp.example.test', $this->resolver(['/_mcp'], null)->issuer(Request::create('https://mcp.example.test/_mcp')));
    }

    public function testResourceFallsBackToTheFirstPathOnAuthorize(): void
    {
        $resolver = $this->resolver(['/_mcp', '/mcp/editors']);
        $request = Request::create('https://mcp.example.test/oauth2/authorize?scope=mcp');

        self::assertSame('https://mcp.example.test/_mcp', $resolver->resource($request));
        self::assertSame([
            'https://mcp.example.test/_mcp',
            'https://mcp.example.test/mcp/editors',
        ], $resolver->resources($request));
    }

    public function testResourceUsesTheMatchingHttpPath(): void
    {
        $resolver = $this->resolver(['/_mcp', '/mcp/editors']);
        $request = Request::create('https://mcp.example.test/mcp/editors');

        self::assertSame('https://mcp.example.test/mcp/editors', $resolver->resource($request));
        self::assertSame(
            'https://mcp.example.test/.well-known/oauth-protected-resource/mcp/editors',
            $resolver->protectedResourceMetadataUrl($request),
        );
        self::assertSame('https://mcp.example.test/mcp/editors', $resolver->resource(Request::create('https://mcp.example.test/mcp/%65ditors')));
    }

    public function testResourceUsesTheWellKnownPathAttribute(): void
    {
        $resolver = $this->resolver(['/_mcp', '/mcp/editors']);
        $request = Request::create('https://mcp.example.test/.well-known/oauth-protected-resource/mcp/editors');
        $request->attributes->set('path', 'mcp/editors');

        self::assertSame('https://mcp.example.test/mcp/editors', $resolver->resource($request));
    }

    /**
     * @param list<string> $resourcePaths
     */
    private function resolver(array $resourcePaths, ?string $publicBaseUrl = 'https://mcp.example.test'): IssuerResolver
    {
        $settings = new McpOauthSettings(
            resourcePaths: $resourcePaths,
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: $publicBaseUrl,
        );

        return new IssuerResolver($settings, new CanonicalResourceUri());
    }
}

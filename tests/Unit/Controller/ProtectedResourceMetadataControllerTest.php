<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\Controller;

use Recranet\McpOauthBundle\Controller\ProtectedResourceMetadataController;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class ProtectedResourceMetadataControllerTest extends TestCase
{
    public function testAdvertisesTheConfiguredScopes(): void
    {
        $payload = $this->payload(['mcp']);

        self::assertSame(['mcp'], $payload['scopes_supported']);
    }

    public function testLeavesOutScopesWhenNoneAreConfigured(): void
    {
        $payload = $this->payload([]);

        self::assertArrayNotHasKey('scopes_supported', $payload);
        self::assertSame('https://mcp.example.test/_mcp', $payload['resource']);
    }

    /**
     * @param list<string> $scopes
     *
     * @return array<string, mixed>
     */
    private function payload(array $scopes): array
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: $scopes,
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $controller = new ProtectedResourceMetadataController($settings, new IssuerResolver($settings, new CanonicalResourceUri()));

        $payload = json_decode((string) $controller(Request::create('https://mcp.example.test/.well-known/oauth-protected-resource'))->getContent(), true);
        self::assertIsArray($payload);

        return $payload;
    }
}

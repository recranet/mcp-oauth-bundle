<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\Controller;

use Recranet\McpOauthBundle\Controller\AuthorizationServerMetadataController;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AuthorizationServerMetadata;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;

final class AuthorizationServerMetadataControllerTest extends TestCase
{
    public function testLinksToLeagueRoutesUnderAnyPrefix(): void
    {
        $payload = $this->payload(['mcp'], '/api/oauth');

        self::assertSame('https://mcp.example.test/api/oauth/authorize', $payload['authorization_endpoint']);
        self::assertSame('https://mcp.example.test/api/oauth/token', $payload['token_endpoint']);
        self::assertSame(['mcp'], $payload['scopes_supported']);
    }

    public function testLeavesOutScopesWhenNoneAreConfigured(): void
    {
        self::assertArrayNotHasKey('scopes_supported', $this->payload([], '/oauth2'));
    }

    /**
     * @param list<string> $scopes
     *
     * @return array<string, mixed>
     */
    private function payload(array $scopes, string $leaguePrefix): array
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
        $issuerResolver = new IssuerResolver($settings, new CanonicalResourceUri());
        $routes = new RouteCollection();
        $routes->add('oauth2_authorize', new Route($leaguePrefix.'/authorize'));
        $routes->add('oauth2_token', new Route($leaguePrefix.'/token'));
        $controller = new AuthorizationServerMetadataController(
            $settings,
            $issuerResolver,
            new UrlGenerator($routes, new RequestContext()),
            new AuthorizationServerMetadata($settings, $issuerResolver),
        );

        $payload = json_decode((string) $controller(Request::create('https://mcp.example.test/.well-known/oauth-authorization-server'))->getContent(), true);
        self::assertIsArray($payload);

        return $payload;
    }
}

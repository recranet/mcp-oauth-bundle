<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AuthorizationServerMetadata;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class AuthorizationServerMetadataTest extends TestCase
{
    public function testAddsTheMcpFieldsToAppMetadata(): void
    {
        $metadata = $this->metadata(cimdEnabled: true)->extend($this->request(), [
            'issuer' => 'https://app.example.test',
            'authorization_endpoint' => 'https://mcp.example.test/oauth2/authorize',
            'scopes_supported' => ['me', 'items:read'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'code_challenge_methods_supported' => ['S256'],
        ]);

        self::assertSame([
            'issuer' => 'https://mcp.example.test',
            'authorization_endpoint' => 'https://mcp.example.test/oauth2/authorize',
            'scopes_supported' => ['me', 'items:read'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
            'client_id_metadata_document_supported' => true,
        ], $metadata);
    }

    public function testAddsS256NextToOtherChallengeMethods(): void
    {
        $metadata = $this->metadata()->extend($this->request(), ['code_challenge_methods_supported' => ['plain']]);

        self::assertSame(['plain', 'S256'], $metadata['code_challenge_methods_supported']);
    }

    public function testAddsNoAuthMethodsWithoutCimd(): void
    {
        $metadata = $this->metadata(cimdEnabled: false, issuerIdentification: false)->extend($this->request(), []);

        self::assertSame([
            'issuer' => 'https://mcp.example.test',
            'code_challenge_methods_supported' => ['S256'],
        ], $metadata);
    }

    private function request(): Request
    {
        return Request::create('https://app.example.test/.well-known/oauth-authorization-server');
    }

    private function metadata(bool $cimdEnabled = true, bool $issuerIdentification = true): AuthorizationServerMetadata
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            scopes: [],
            cimdEnabled: $cimdEnabled,
            trustedDomains: [],
            resourceIndicators: true,
            issuerIdentification: $issuerIdentification,
            publicBaseUrl: 'https://mcp.example.test',
        );

        return new AuthorizationServerMetadata($settings, new IssuerResolver($settings, new CanonicalResourceUri()));
    }
}

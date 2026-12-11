<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Controller;

use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AuthorizationServerMetadata;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class AuthorizationServerMetadataController
{
    public function __construct(
        private McpOauthSettings $settings,
        private IssuerResolver $issuerResolver,
        private UrlGeneratorInterface $urlGenerator,
        private AuthorizationServerMetadata $metadata,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        $issuer = $this->issuerResolver->issuer($request);
        $payload = [
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer.$this->urlGenerator->generate('oauth2_authorize'),
            'token_endpoint' => $issuer.$this->urlGenerator->generate('oauth2_token'),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => AuthorizationServerMetadata::TOKEN_ENDPOINT_AUTH_METHODS,
        ];

        if ([] !== $this->settings->scopes) {
            $payload['scopes_supported'] = $this->settings->scopes;
        }

        $response = new JsonResponse($this->metadata->extend($request, $payload));
        $response->headers->set('Access-Control-Allow-Origin', '*');
        $response->headers->set('Cache-Control', 'public, max-age=3600');

        return $response;
    }
}

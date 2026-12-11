<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\Request;

final readonly class AuthorizationServerMetadata
{
    /**
     * League reads client credentials from the Basic header or the request body,
     * so the token endpoint accepts both secret methods for any confidential client.
     */
    public const TOKEN_ENDPOINT_AUTH_METHODS = [
        'client_secret_basic',
        'client_secret_post',
        'none',
    ];

    public function __construct(
        private McpOauthSettings $settings,
        private IssuerResolver $issuerResolver,
    ) {
    }

    /**
     * @param array<string, mixed> $metadata
     *
     * @return array<string, mixed>
     */
    public function extend(Request $request, array $metadata): array
    {
        $metadata['issuer'] = $this->issuerResolver->issuer($request);
        $metadata['code_challenge_methods_supported'] = self::union($metadata['code_challenge_methods_supported'] ?? [], ['S256']);

        $tokenEndpointAuthMethods = match (true) {
            $this->settings->dcrEnabled => self::TOKEN_ENDPOINT_AUTH_METHODS,
            $this->settings->cimdEnabled => ['none'],
            default => [],
        };
        if ([] !== $tokenEndpointAuthMethods) {
            $metadata['token_endpoint_auth_methods_supported'] = self::union($metadata['token_endpoint_auth_methods_supported'] ?? [], $tokenEndpointAuthMethods);
        }

        if ($this->settings->issuerIdentification) {
            $metadata['authorization_response_iss_parameter_supported'] = true;
        }
        if ($this->settings->cimdEnabled) {
            $metadata['client_id_metadata_document_supported'] = true;
        }
        if ($this->settings->dcrEnabled) {
            $metadata['registration_endpoint'] = $this->issuerResolver->registrationUrl($request);
        }

        return $metadata;
    }

    /**
     * @param list<string> $added
     *
     * @return list<mixed>
     */
    private static function union(mixed $existing, array $added): array
    {
        return array_values(array_unique([...(\is_array($existing) ? array_values($existing) : []), ...$added], \SORT_REGULAR));
    }
}

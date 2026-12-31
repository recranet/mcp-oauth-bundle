<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\Request;

final readonly class AuthorizationServerMetadata
{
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

        if ($this->settings->issuerIdentification) {
            $metadata['authorization_response_iss_parameter_supported'] = true;
        }
        if ($this->settings->cimdEnabled) {
            $metadata['token_endpoint_auth_methods_supported'] = self::union($metadata['token_endpoint_auth_methods_supported'] ?? [], ['none']);
            $metadata['client_id_metadata_document_supported'] = true;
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

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Consent;

final readonly class ConsentRequest
{
    /**
     * @param list<string> $scopes
     */
    public function __construct(
        public string $id,
        public string $clientId,
        public string $clientName,
        public array $scopes,
        public string $redirectUri,
        public string $authorizeUrl,
    ) {
    }
}

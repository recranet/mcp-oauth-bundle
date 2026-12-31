<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle;

final readonly class McpOauthSettings
{
    /**
     * @param list<string> $resourcePaths MCP HTTP paths from mcp.servers.*.http.path
     * @param list<string> $scopes
     * @param list<string> $trustedDomains
     */
    public function __construct(
        public array $resourcePaths,
        public array $scopes,
        public bool $cimdEnabled,
        public array $trustedDomains,
        public bool $resourceIndicators,
        public bool $issuerIdentification,
        public ?string $publicBaseUrl,
    ) {
    }
}

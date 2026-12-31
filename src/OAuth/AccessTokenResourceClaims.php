<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\RequestStack;

final readonly class AccessTokenResourceClaims
{
    public const REQUEST_ATTRIBUTE = 'mcp_oauth.resource';

    public function __construct(
        private McpOauthSettings $settings,
        private RequestStack $requestStack,
        private McpRequestGuard $mcpRequestGuard,
    ) {
    }

    /**
     * @return array<string, string>
     */
    public function claims(): array
    {
        if (!$this->settings->resourceIndicators) {
            return [];
        }

        $request = $this->requestStack->getCurrentRequest();
        if (null === $request || !$this->mcpRequestGuard->isTokenRequest($request)) {
            return [];
        }

        $resource = $this->mcpRequestGuard->mcpResource($request);
        if (null === $resource) {
            return [];
        }

        $request->attributes->set(self::REQUEST_ATTRIBUTE, $resource);

        return [
            'resource' => $resource,
            'aud' => $resource,
        ];
    }
}

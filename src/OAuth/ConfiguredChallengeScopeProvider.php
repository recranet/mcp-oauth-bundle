<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final readonly class ConfiguredChallengeScopeProvider implements ChallengeScopeProviderInterface
{
    public function __construct(
        private McpOauthSettings $settings,
    ) {
    }

    public function scopes(Request $request, ?AccessDeniedException $denial): array
    {
        return $this->settings->scopes;
    }
}

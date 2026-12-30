<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Recranet\McpOauthBundle\OAuth\ChallengeScopeProviderInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final class RoleScopeProvider implements ChallengeScopeProviderInterface
{
    private const SCOPES = ['mcp', 'files:read', 'files:write', 'items:read'];

    public function scopes(Request $request, ?AccessDeniedException $denial): array
    {
        if (null === $denial) {
            return ['mcp'];
        }

        $scopes = [];
        foreach (self::SCOPES as $scope) {
            if (\in_array('ROLE_OAUTH2_'.strtoupper($scope), $denial->getAttributes(), true)) {
                $scopes[] = $scope;
            }
        }

        return $scopes;
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * Decides which scopes the WWW-Authenticate challenge of an MCP endpoint names.
 */
interface ChallengeScopeProviderInterface
{
    /**
     * @param AccessDeniedException|null $denial the denied access check behind a 403, whose getAttributes() are the
     *                                           denied attributes; null for a 401, or a 403 without such an exception
     *
     * @return list<string> the scopes the request needs; an empty list leaves "scope" out of the challenge
     */
    public function scopes(Request $request, ?AccessDeniedException $denial): array;
}

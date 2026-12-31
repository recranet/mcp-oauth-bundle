<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;
use Symfony\AI\AiBundle\Security\Attribute\IsGrantedTool;

#[McpTool]
#[IsGrantedTool('ROLE_OAUTH2_ITEMS:READ')]
final class ListItemsTool
{
    /**
     * @return list<string>
     */
    public function __invoke(): array
    {
        return [];
    }
}

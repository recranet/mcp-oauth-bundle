<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;
use Recranet\McpOauthBundle\Attribute\RequiresScope;

#[McpTool]
#[RequiresScope('items:read')]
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

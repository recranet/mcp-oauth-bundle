<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;

final class PublicTool
{
    #[McpTool(name: 'ping')]
    public function ping(): string
    {
        return 'pong';
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;
use Recranet\McpOauthBundle\Attribute\RequiresScope;

final class ScopeOnNonTool
{
    #[McpTool(name: 'ping')]
    public function ping(): string
    {
        return 'pong';
    }

    #[RequiresScope('admin')]
    public function helper(): string
    {
        return 'helper';
    }
}

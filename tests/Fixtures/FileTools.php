<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;
use Recranet\McpOauthBundle\Attribute\RequiresScope;

#[RequiresScope('files:read')]
final class FileTools
{
    #[McpTool(name: 'read_file')]
    public function read(): string
    {
        return 'content';
    }

    #[McpTool]
    #[RequiresScope('files:write')]
    public function deleteFile(): string
    {
        return 'deleted';
    }
}

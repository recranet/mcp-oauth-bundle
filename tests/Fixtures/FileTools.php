<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Mcp\Capability\Attribute\McpTool;
use Symfony\AI\AiBundle\Security\Attribute\IsGrantedTool;

#[IsGrantedTool('ROLE_OAUTH2_FILES:READ')]
final class FileTools
{
    #[McpTool(name: 'read_file')]
    public function read(): string
    {
        return 'content';
    }

    #[McpTool]
    #[IsGrantedTool('ROLE_OAUTH2_FILES:WRITE')]
    public function deleteFile(): string
    {
        return 'deleted';
    }
}

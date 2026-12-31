<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Symfony\AI\AiBundle\Security\Attribute\IsGrantedTool;

final class ToolWithSubject
{
    #[IsGrantedTool('EDIT', subject: 'id')]
    public function edit(int $id): string
    {
        return 'edited';
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Attribute;

/**
 * The OAuth scopes a call of this MCP tool needs, next to #[McpTool]. On a class, every tool of the class needs them.
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class RequiresScope
{
    /** @var list<string> */
    public array $scopes;

    public function __construct(string ...$scopes)
    {
        $this->scopes = array_values($scopes);
    }
}

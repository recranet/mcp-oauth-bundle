<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use PHPUnit\Framework\TestCase;
use Recranet\McpOauthBundle\DependencyInjection\ScopePolicyPass;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\Tests\Fixtures\FileTools;
use Recranet\McpOauthBundle\Tests\Fixtures\ListItemsTool;
use Recranet\McpOauthBundle\Tests\Fixtures\ScopeOnNonTool;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\LogicException;

final class ScopePolicyPassTest extends TestCase
{
    public function testAddsTheScopesOfRequiresScopeUnderTheToolName(): void
    {
        $container = $this->container(tools: ['search' => ['files:read']]);
        $container->register(FileTools::class, FileTools::class)
            ->addTag('mcp.tool', ['method' => 'read'])
            ->addTag('mcp.tool', ['method' => 'deleteFile']);
        $container->register('app.list_items', ListItemsTool::class)
            ->addTag('mcp.tool', ['method' => '__invoke']);

        (new ScopePolicyPass())->process($container);

        self::assertSame([
            'search' => ['files:read'],
            'read_file' => ['files:read'],
            'deleteFile' => ['files:read', 'files:write'],
            'ListItemsTool' => ['items:read'],
        ], $container->getDefinition(ScopePolicyPass::SCOPE_POLICY)->getArgument('$tools'));
    }

    public function testRejectsAToolDeclaredInTheConfigAndWithTheAttribute(): void
    {
        $container = $this->container(tools: ['read_file' => ['files:read']]);
        $container->register(FileTools::class, FileTools::class)->addTag('mcp.tool', ['method' => 'read']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('"read_file"');

        (new ScopePolicyPass())->process($container);
    }

    public function testRejectsTheAttributeOnAMethodThatIsNoTool(): void
    {
        $container = $this->container();
        $container->register(ScopeOnNonTool::class, ScopeOnNonTool::class)
            ->addTag('mcp.tool', ['method' => 'ping'])
            ->addTag(ScopePolicyPass::TAG, ['method' => 'helper']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('method "helper()" does not belong to an MCP tool');

        (new ScopePolicyPass())->process($container);
    }

    public function testRejectsTheAttributeWhenTheScopePolicyIsOff(): void
    {
        $container = $this->container();
        $container->removeDefinition(ScopePolicyPass::SCOPE_POLICY);
        $container->register(FileTools::class, FileTools::class)->addTag(ScopePolicyPass::TAG);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('needs "mcp_oauth.scope_policy" to be enabled');

        (new ScopePolicyPass())->process($container);
    }

    public function testRejectsAScopeThatScopesDoesNotList(): void
    {
        $container = $this->container(scopes: ['mcp', 'files:read'], implies: ['files:admin' => ['files:read']]);
        $container->register(FileTools::class, FileTools::class)->addTag('mcp.tool', ['method' => 'deleteFile']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('"files:admin", "files:write"');

        (new ScopePolicyPass())->process($container);
    }

    public function testAcceptsAnyScopeWhenScopesIsEmpty(): void
    {
        $container = $this->container(scopes: [], implies: ['files:admin' => ['files:read']]);
        $container->register(FileTools::class, FileTools::class)->addTag('mcp.tool', ['method' => 'deleteFile']);

        (new ScopePolicyPass())->process($container);

        self::assertSame(['deleteFile' => ['files:read', 'files:write']], $container->getDefinition(ScopePolicyPass::SCOPE_POLICY)->getArgument('$tools'));
    }

    public function testRejectsAnInvalidScope(): void
    {
        $container = $this->container(scopes: [], default: ['files read']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Invalid "mcp_oauth.scope_policy"');

        (new ScopePolicyPass())->process($container);
    }

    /**
     * @param list<string>                $scopes
     * @param list<string>                $default
     * @param array<string, list<string>> $tools
     * @param array<string, list<string>> $implies
     */
    private function container(array $scopes = ['mcp', 'files:read', 'files:write', 'items:read'], array $default = ['mcp'], array $tools = [], array $implies = []): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register(McpOauthSettings::class)->setArgument('$scopes', $scopes);
        $container->register(ScopePolicyPass::SCOPE_POLICY, ScopePolicy::class)->setArguments([
            '$default' => $default,
            '$methods' => [],
            '$tools' => $tools,
            '$implies' => $implies,
        ]);

        return $container;
    }
}

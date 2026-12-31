<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use PHPUnit\Framework\TestCase;
use Recranet\McpOauthBundle\DependencyInjection\IsGrantedToolPass;
use Recranet\McpOauthBundle\EventListener\IsGrantedToolListener;
use Recranet\McpOauthBundle\Tests\Fixtures\FileTools;
use Recranet\McpOauthBundle\Tests\Fixtures\ListItemsTool;
use Recranet\McpOauthBundle\Tests\Fixtures\PublicTool;
use Recranet\McpOauthBundle\Tests\Fixtures\ToolWithSubject;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\LogicException;

final class IsGrantedToolPassTest extends TestCase
{
    public function testCollectsTheGuardedToolsOfEachServer(): void
    {
        $container = $this->container([
            'public' => [[[FileTools::class, 'read'], 'read_file'], [[PublicTool::class, 'ping'], 'ping']],
            'internal' => [[[FileTools::class, 'deleteFile'], null], [['app.list_items', '__invoke'], null]],
            'open' => [[[PublicTool::class, 'ping'], 'ping']],
        ]);
        $container->register('app.list_items', ListItemsTool::class);

        (new IsGrantedToolPass())->process($container);

        self::assertSame([
            'mcp.server.public.controller::handle' => ['read_file' => [FileTools::class, 'read']],
            'mcp.server.internal.controller::handle' => [
                'deleteFile' => [FileTools::class, 'deleteFile'],
                'ListItemsTool' => [ListItemsTool::class, '__invoke'],
            ],
        ], $container->getDefinition(IsGrantedToolListener::class)->getArgument('$tools'));
    }

    public function testRemovesTheListenerWithoutGuardedTools(): void
    {
        $container = $this->container(['public' => [[[PublicTool::class, 'ping'], 'ping']]]);

        (new IsGrantedToolPass())->process($container);

        self::assertFalse($container->hasDefinition(IsGrantedToolListener::class));
    }

    public function testRejectsASubject(): void
    {
        $container = $this->container(['public' => [[[ToolWithSubject::class, 'edit'], 'edit']]]);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('ToolWithSubject::edit()" has a subject');

        (new IsGrantedToolPass())->process($container);
    }

    /**
     * @param array<string, list<array{array{string, string}, string|null}>> $servers
     */
    private function container(array $servers): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->setParameter('mcp.servers.elements', $servers);
        $container->register(IsGrantedToolListener::class, IsGrantedToolListener::class);
        foreach ($servers as $server => $tools) {
            $builder = $container->register('mcp.server.'.$server.'.builder');
            foreach ($tools as $arguments) {
                $builder->addMethodCall('addTool', $arguments);
            }
        }

        return $container;
    }
}

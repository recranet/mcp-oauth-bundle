<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\DependencyInjection;

use Mcp\Capability\Discovery\ElementMetadataResolver;
use Recranet\McpOauthBundle\EventListener\IsGrantedToolListener;
use Symfony\AI\AiBundle\Security\Attribute\IsGrantedTool;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\LogicException;

/**
 * Gives IsGrantedToolListener the tools with #[IsGrantedTool] of each MCP server, as symfony/mcp-bundle registers them.
 */
final class IsGrantedToolPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasDefinition(IsGrantedToolListener::class)) {
            return;
        }

        /** @var array<string, mixed> $servers */
        $servers = $container->getParameter('mcp.servers.elements');
        $tools = [];
        foreach (array_keys($servers) as $server) {
            $builder = $container->getDefinition(\sprintf('mcp.server.%s.builder', $server));
            $serverTools = $this->guardedTools($container, $builder);
            if ([] !== $serverTools) {
                $tools[\sprintf('mcp.server.%s.controller::handle', $server)] = $serverTools;
            }
        }

        if ([] === $tools) {
            $container->removeDefinition(IsGrantedToolListener::class);

            return;
        }

        $escapedTools = $container->getParameterBag()->escapeValue($tools);
        $container->getDefinition(IsGrantedToolListener::class)->setArgument('$tools', $escapedTools);
    }

    /**
     * @return array<string, array{class-string, string}>
     */
    private function guardedTools(ContainerBuilder $container, Definition $builder): array
    {
        $tools = [];
        foreach ($builder->getMethodCalls() as [$call, $arguments]) {
            if ('addTool' !== $call) {
                continue;
            }

            [$service, $method] = $arguments[0];
            $class = $this->handlerClass($container, $service);
            $reflectionMethod = new \ReflectionMethod($class, $method);
            $attributes = IsGrantedToolListener::attributes($class, $method);
            if ([] === $attributes) {
                continue;
            }

            foreach ($attributes as $attribute) {
                if (null !== $attribute->subject) {
                    throw new LogicException(\sprintf('#[IsGrantedTool] on the MCP tool "%s::%s()" has a subject, which is not supported for MCP tools: check the subject in the tool.', $class, $method));
                }
            }

            $configuredName = $container->getParameterBag()->unescapeValue($arguments[1]);
            $name = ElementMetadataResolver::resolveName($reflectionMethod, $configuredName);
            $tools[$name] = [$class, $method];
        }

        return $tools;
    }

    /**
     * @return class-string
     */
    private function handlerClass(ContainerBuilder $container, string $service): string
    {
        $class = $container->has($service) ? $container->findDefinition($service)->getClass() ?? $service : $service;
        $resolvedClass = $container->getParameterBag()->resolveValue($class);
        if (!\is_string($resolvedClass) || !class_exists($resolvedClass)) {
            throw new LogicException(\sprintf('The MCP tool handler "%s" has no class to read #[IsGrantedTool] from.', $service));
        }

        return $resolvedClass;
    }
}

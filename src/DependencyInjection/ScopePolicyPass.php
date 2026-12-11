<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\DependencyInjection;

use Mcp\Capability\Attribute\McpTool;
use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use Recranet\McpOauthBundle\Attribute\RequiresScope;
use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\LogicException;

final class ScopePolicyPass implements CompilerPassInterface
{
    public const TAG = 'mcp_oauth.requires_scope';
    public const SCOPE_POLICY = 'mcp_oauth.scope_policy';

    private const TOOL_TAG = 'mcp.tool';

    public function process(ContainerBuilder $container): void
    {
        $declarations = $container->findTaggedServiceIds(self::TAG);
        if (!$container->hasDefinition(self::SCOPE_POLICY)) {
            if ([] !== $declarations) {
                throw new LogicException(\sprintf('The services "%s" use #[RequiresScope], which needs "mcp_oauth.scope_policy" to be enabled.', implode('", "', array_keys($declarations))));
            }

            return;
        }

        $policy = $container->getDefinition(self::SCOPE_POLICY);
        $parameters = $container->getParameterBag();

        /** @var array<string, list<string>> $configuredTools */
        $configuredTools = $parameters->resolveValue($policy->getArgument('$tools'));
        [$attributeTools, $toolMethods] = $this->attributeTools($container);

        foreach ($declarations as $serviceId => $tags) {
            foreach ($tags as $tag) {
                $method = $tag['method'] ?? null;
                if (null === $method ? !isset($toolMethods[$serviceId]) : !isset($toolMethods[$serviceId][$method])) {
                    throw new LogicException(\sprintf('#[RequiresScope] on service "%s"%s does not belong to an MCP tool: put it next to #[McpTool].', $serviceId, null === $method ? '' : \sprintf(' method "%s()"', $method)));
                }
            }
        }

        $both = array_intersect_key($configuredTools, $attributeTools);
        if ([] !== $both) {
            throw new LogicException(\sprintf('The scopes of the MCP tools "%s" are declared both in "mcp_oauth.scope_policy.tools" and with #[RequiresScope]: declare them in one place.', implode('", "', array_keys($both))));
        }

        $tools = $configuredTools + $attributeTools;
        $policy->setArgument('$tools', $tools);

        /** @var list<string> $default */
        $default = $parameters->resolveValue($policy->getArgument('$default'));
        /** @var array<string, list<string>> $methods */
        $methods = $parameters->resolveValue($policy->getArgument('$methods'));
        /** @var array<string, list<string>> $implies */
        $implies = $parameters->resolveValue($policy->getArgument('$implies'));

        try {
            new ScopePolicy($default, $methods, $tools, $implies);
        } catch (\InvalidArgumentException $e) {
            throw new LogicException(\sprintf('Invalid "mcp_oauth.scope_policy": %s', $e->getMessage()), 0, $e);
        }

        /** @var list<string> $announced */
        $announced = $parameters->resolveValue($container->getDefinition(McpOauthSettings::class)->getArgument('$scopes'));
        if ([] === $announced) {
            return;
        }

        $used = array_merge($default, array_keys($implies), ...array_values($methods), ...array_values($tools), ...array_values($implies));
        $missing = array_values(array_unique(array_diff($used, $announced)));
        if ([] !== $missing) {
            throw new LogicException(\sprintf('The scope policy uses the scopes "%s", which "mcp_oauth.scopes" does not list. Add them there, so they are announced in scopes_supported and set on the clients this bundle creates.', implode('", "', $missing)));
        }
    }

    /**
     * @return array{array<string, list<string>>, array<string, array<string, true>>}
     */
    private function attributeTools(ContainerBuilder $container): array
    {
        $declared = [];
        $toolMethods = [];

        foreach ($container->findTaggedServiceIds(self::TOOL_TAG) as $serviceId => $tags) {
            $definition = $container->getDefinition($serviceId);
            if ($definition->isAbstract()) {
                continue;
            }

            $class = $container->getParameterBag()->resolveValue($definition->getClass() ?? $serviceId);
            if (!\is_string($class) || !class_exists($class)) {
                continue;
            }

            $classScopes = self::scopes((new \ReflectionClass($class))->getAttributes(RequiresScope::class));
            foreach ($tags as $tag) {
                $method = $tag['method'] ?? '__invoke';
                if (!method_exists($class, $method)) {
                    continue;
                }

                $reflection = new \ReflectionMethod($class, $method);
                $tool = self::toolAttribute($reflection);
                if (null === $tool) {
                    continue;
                }

                $toolMethods[$serviceId][$method] = true;
                $scopes = array_merge($classScopes, self::scopes($reflection->getAttributes(RequiresScope::class)));
                if ([] === $scopes) {
                    continue;
                }

                $name = $tool->name ?? ('__invoke' === $method ? $reflection->getDeclaringClass()->getShortName() : $method);
                $declared[$name][] = $scopes;
            }
        }

        $tools = array_map(static fn (array $lists): array => array_values(array_unique(array_merge(...$lists))), $declared);

        return [$tools, $toolMethods];
    }

    private static function toolAttribute(\ReflectionMethod $method): ?McpTool
    {
        $attributes = $method->getAttributes(McpTool::class, \ReflectionAttribute::IS_INSTANCEOF);
        if ([] === $attributes && '__invoke' === $method->getName()) {
            $attributes = $method->getDeclaringClass()->getAttributes(McpTool::class, \ReflectionAttribute::IS_INSTANCEOF);
        }

        return [] !== $attributes ? $attributes[0]->newInstance() : null;
    }

    /**
     * @param list<\ReflectionAttribute<RequiresScope>> $attributes
     *
     * @return list<string>
     */
    private static function scopes(array $attributes): array
    {
        return array_merge(...array_map(static fn (\ReflectionAttribute $attribute): array => $attribute->newInstance()->scopes, $attributes));
    }
}

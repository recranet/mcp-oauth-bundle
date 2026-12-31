<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\DependencyInjection;

use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\LogicException;
use Symfony\Component\DependencyInjection\Extension\ConfigurationExtensionInterface;

final class LeagueClientClassPass implements CompilerPassInterface
{
    private const EXTENSION = 'league_oauth2_server';

    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasDefinition(LeagueClientSynchronizer::class)) {
            return;
        }

        $clientClass = $container->hasExtension(self::EXTENSION)
            ? self::clientClassFromConfig($this->leagueConfig($container))
            : Client::class;

        $container->getDefinition(LeagueClientSynchronizer::class)->setArgument('$clientClass', $clientClass);
    }

    /**
     * @param array<string, mixed> $config Processed `league_oauth2_server` extension config
     *
     * @return class-string<AbstractClient>
     */
    public static function clientClassFromConfig(array $config): string
    {
        $clientClass = $config['client']['classname'] ?? Client::class;
        if (!\is_string($clientClass) || !is_a($clientClass, AbstractClient::class, true)) {
            throw new LogicException(\sprintf('MCP OAuth creates clients with "league_oauth2_server.client.classname", which must be a "%s".', AbstractClient::class));
        }

        return $clientClass;
    }

    /**
     * @return array<string, mixed>
     */
    private function leagueConfig(ContainerBuilder $container): array
    {
        $extension = $container->getExtension(self::EXTENSION);
        if (!$extension instanceof ConfigurationExtensionInterface) {
            throw new LogicException('The "league_oauth2_server" extension does not expose a configuration tree.');
        }

        $configs = $container->getParameterBag()->resolveValue($container->getExtensionConfig(self::EXTENSION));
        $configuration = $extension->getConfiguration($configs, $container);
        if (null === $configuration) {
            throw new LogicException('The "league_oauth2_server" extension does not expose a configuration tree.');
        }

        return (new Processor())->processConfiguration($configuration, $configs);
    }
}

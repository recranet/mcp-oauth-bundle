<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Recranet\McpOauthBundle\McpOauthBundle;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\ConfigurationExtensionInterface;

final class CimdConfigurationTest extends TestCase
{
    public function testIsOnByDefault(): void
    {
        self::assertTrue($this->processConfig([])['cimd']['enabled']);
    }

    public function testCanBeTurnedOffWithFalse(): void
    {
        self::assertFalse($this->processConfig(['cimd' => false])['cimd']['enabled']);
    }

    public function testKeepsItsOptionsWhenTurnedOff(): void
    {
        $config = $this->processConfig(['cimd' => ['enabled' => false, 'trusted_domains' => ['example.com']]]);

        self::assertFalse($config['cimd']['enabled']);
        self::assertSame(['example.com'], $config['cimd']['trusted_domains']);
    }

    public function testAcceptsNoMcpScopes(): void
    {
        self::assertSame([], $this->processConfig(['scopes' => []])['scopes']);
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private function processConfig(array $config): array
    {
        $extension = (new McpOauthBundle())->getContainerExtension();
        self::assertInstanceOf(ConfigurationExtensionInterface::class, $extension);
        $configuration = $extension->getConfiguration([], new ContainerBuilder());
        self::assertInstanceOf(ConfigurationInterface::class, $configuration);

        return (new Processor())->processConfiguration($configuration, [$config]);
    }
}

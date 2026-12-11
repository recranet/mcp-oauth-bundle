<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Recranet\McpOauthBundle\McpOauthBundle;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\ConfigurationExtensionInterface;

final class DcrConfigurationTest extends TestCase
{
    public function testDefaults(): void
    {
        $config = $this->process([]);

        self::assertSame([], $config['dcr']['redirect_uri_schemes']);
        self::assertNull($config['dcr']['rate_limiter']);
    }

    public function testAcceptsCustomScheme(): void
    {
        $config = $this->process(['redirect_uri_schemes' => ['com.example.app', 'cursor']]);

        self::assertSame(['com.example.app', 'cursor'], $config['dcr']['redirect_uri_schemes']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function forbiddenSchemes(): iterable
    {
        yield 'javascript' => ['javascript'];
        yield 'data' => ['data'];
        yield 'file' => ['file'];
        yield 'http' => ['http'];
        yield 'uppercase' => ['Cursor'];
        yield 'with colon' => ['cursor:'];
    }

    #[DataProvider('forbiddenSchemes')]
    public function testRejectsForbiddenScheme(string $scheme): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->process(['redirect_uri_schemes' => [$scheme]]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function switchableFeatures(): iterable
    {
        yield 'cimd' => ['cimd'];
        yield 'dcr' => ['dcr'];
    }

    #[DataProvider('switchableFeatures')]
    public function testFeatureIsOnByDefault(string $feature): void
    {
        self::assertTrue($this->processConfig([])[$feature]['enabled']);
    }

    #[DataProvider('switchableFeatures')]
    public function testFeatureCanBeTurnedOffWithFalse(string $feature): void
    {
        self::assertFalse($this->processConfig([$feature => false])[$feature]['enabled']);
    }

    public function testTurnedOffFeatureKeepsItsOptions(): void
    {
        $config = $this->processConfig([
            'cimd' => ['enabled' => false, 'trusted_domains' => ['example.com']],
            'dcr' => ['enabled' => false, 'redirect_uri_schemes' => ['com.example.app']],
        ]);

        self::assertFalse($config['cimd']['enabled']);
        self::assertSame(['example.com'], $config['cimd']['trusted_domains']);
        self::assertFalse($config['dcr']['enabled']);
        self::assertSame(['com.example.app'], $config['dcr']['redirect_uri_schemes']);
    }

    public function testRejectsDcrWithoutMcpScopes(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Set "dcr: false" or list your MCP scopes.');

        $this->processConfig(['scopes' => []]);
    }

    public function testAcceptsNoMcpScopesWithDcrOff(): void
    {
        $config = $this->processConfig(['scopes' => [], 'dcr' => false, 'consent' => false]);

        self::assertSame([], $config['scopes']);
        self::assertFalse($config['dcr']['enabled']);
    }

    /**
     * @param array<string, mixed> $dcr
     *
     * @return array<string, mixed>
     */
    private function process(array $dcr): array
    {
        return $this->processConfig(['dcr' => $dcr]);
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

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\DependencyInjection\ScopePolicyPass;
use Recranet\McpOauthBundle\EventListener\PkceListener;
use Recranet\McpOauthBundle\EventListener\ScopePolicyListener;
use Recranet\McpOauthBundle\McpOauthBundle;
use Recranet\McpOauthBundle\McpOauthSettings;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;

final class McpOauthExtensionTest extends TestCase
{
    public function testAsksForConsentOnTheBundlePageByDefault(): void
    {
        $container = $this->load([]);

        self::assertFalse($container->getDefinition(ConsentListener::class)->getArgument('$autoApprove'));
        self::assertSame(PageConsentEntryPoint::class, (string) $container->getAlias(ConsentEntryPointInterface::class));
    }

    public function testUsesTheConfiguredConsentEntryPoint(): void
    {
        $container = $this->load(['consent' => ['entry_point' => 'app.consent_entry_point']]);

        self::assertSame('app.consent_entry_point', (string) $container->getAlias(ConsentEntryPointInterface::class));
    }

    public function testAutoApprovesConsent(): void
    {
        self::assertTrue($this->load(['consent' => ['auto_approve' => true]])->getDefinition(ConsentListener::class)->getArgument('$autoApprove'));
    }

    public function testLeavesConsentToTheAppWhenDisabled(): void
    {
        $container = $this->load(['consent' => false]);

        self::assertFalse($container->hasDefinition(ConsentListener::class));
        self::assertTrue($container->hasDefinition(PkceListener::class));
    }

    public function testRejectsAnUnknownConsentValue(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->load(['consent' => 'app']);
    }

    public function testAppCanSetTheResourcePaths(): void
    {
        self::assertSame([], $this->load([])->getDefinition(McpOauthSettings::class)->getArgument('$resourcePaths'));
        self::assertSame(
            ['/api/_mcp'],
            $this->load(['resource_paths' => ['/api/_mcp/']])->getDefinition(McpOauthSettings::class)->getArgument('$resourcePaths'),
        );
    }

    public function testRejectsAResourcePathWithoutLeadingSlash(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->load(['resource_paths' => ['api/_mcp']]);
    }

    public function testChecksNoScopesByDefault(): void
    {
        $container = $this->load([]);

        self::assertFalse($container->hasDefinition(ScopePolicyListener::class));
        self::assertFalse($container->hasDefinition(ScopePolicyPass::SCOPE_POLICY));
    }

    public function testBuildsTheScopePolicy(): void
    {
        $container = $this->load(['scope_policy' => [
            'default' => ['mcp'],
            'methods' => ['tools/call' => ['mcp:tools']],
            'tools' => ['delete-file' => ['files:write']],
            'implies' => ['files:admin' => ['files:write']],
        ]]);

        self::assertSame([
            '$default' => ['mcp'],
            '$methods' => ['tools/call' => ['mcp:tools']],
            '$tools' => ['delete-file' => ['files:write']],
            '$implies' => ['files:admin' => ['files:write']],
        ], $container->getDefinition(ScopePolicyPass::SCOPE_POLICY)->getArguments());
        self::assertSame(ScopePolicyPass::SCOPE_POLICY, (string) $container->getDefinition(ScopePolicyListener::class)->getArgument('$scopePolicy'));
    }

    public function testEnablesAnEmptyScopePolicyForTheAttribute(): void
    {
        self::assertTrue($this->load(['scope_policy' => true])->hasDefinition(ScopePolicyListener::class));
    }

    /**
     * @param array<string, mixed> $config
     */
    private function load(array $config): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $extension = (new McpOauthBundle())->getContainerExtension();
        self::assertNotNull($extension);
        $extension->load([['public_base_url' => 'https://mcp.example.test'] + $config], $container);

        return $container;
    }
}

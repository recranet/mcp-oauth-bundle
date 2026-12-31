<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\EventListener\PkceListener;
use Recranet\McpOauthBundle\McpOauthBundle;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\ChallengeScopeProviderInterface;
use Recranet\McpOauthBundle\OAuth\ConfiguredChallengeScopeProvider;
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

    public function testNamesTheConfiguredScopesInTheChallengeByDefault(): void
    {
        self::assertSame(ConfiguredChallengeScopeProvider::class, (string) $this->load([])->getAlias(ChallengeScopeProviderInterface::class));
    }

    public function testUsesTheConfiguredChallengeScopeProvider(): void
    {
        $container = $this->load(['challenge_scope_provider' => 'app.challenge_scopes']);

        self::assertSame('app.challenge_scopes', (string) $container->getAlias(ChallengeScopeProviderInterface::class));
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

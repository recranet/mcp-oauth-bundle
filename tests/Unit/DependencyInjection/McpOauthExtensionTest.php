<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\EventListener\LoginRedirectListener;
use Recranet\McpOauthBundle\DependencyInjection\ScopePolicyPass;
use Recranet\McpOauthBundle\EventListener\PkceListener;
use Recranet\McpOauthBundle\EventListener\ScopePolicyListener;
use Recranet\McpOauthBundle\McpOauthBundle;
use Recranet\McpOauthBundle\McpOauthSettings;
use PHPUnit\Framework\Attributes\DataProvider;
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

    /**
     * @return iterable<string, array{string, bool, string}>
     */
    public static function deprecatedConsentModes(): iterable
    {
        yield 'page' => ['page', false, 'Setting "mcp_oauth.consent" to "page" is deprecated, remove the option to use the consent page.'];
        yield 'auto' => ['auto', true, 'Setting "mcp_oauth.consent" to "auto" is deprecated, set "mcp_oauth.consent.auto_approve" to true instead.'];
    }

    #[DataProvider('deprecatedConsentModes')]
    public function testMapsTheDeprecatedConsentModes(string $mode, bool $autoApprove, string $deprecation): void
    {
        [$container, $deprecations] = $this->loadCollectingDeprecations(['consent' => $mode]);

        self::assertSame($autoApprove, $container->getDefinition(ConsentListener::class)->getArgument('$autoApprove'));
        self::assertContains('Since recranet/mcp-oauth-bundle 2.0: '.$deprecation, $deprecations);
    }

    public function testRejectsAnUnknownConsentMode(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->load(['consent' => 'app']);
    }

    public function testLeavesTheLoginToTheFirewallByDefault(): void
    {
        self::assertFalse($this->load([])->hasDefinition(LoginRedirectListener::class));
    }

    public function testRedirectsToTheDeprecatedLoginRoute(): void
    {
        [$container, $deprecations] = $this->loadCollectingDeprecations(['login_route' => 'app_login', 'redirect_query_param' => 'redirect_to']);

        $listener = $container->getDefinition(LoginRedirectListener::class);
        self::assertSame('app_login', $listener->getArgument('$loginRoute'));
        self::assertSame('redirect_to', $listener->getArgument('$redirectQueryParam'));
        self::assertContains('Since recranet/mcp-oauth-bundle 2.0: The "login_route" option at path "mcp_oauth" is deprecated, require login on League\'s authorize route in access_control so the firewall entry point starts the login.', $deprecations);
        self::assertContains('Since recranet/mcp-oauth-bundle 2.0: The "redirect_query_param" option at path "mcp_oauth" is deprecated, require login on League\'s authorize route in access_control so the firewall entry point starts the login.', $deprecations);
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array{ContainerBuilder, list<string>}
     */
    private function loadCollectingDeprecations(array $config): array
    {
        $deprecations = [];
        set_error_handler(static function (int $type, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, \E_USER_DEPRECATED);
        try {
            $container = $this->load($config);
        } finally {
            restore_error_handler();
        }

        return [$container, $deprecations];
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

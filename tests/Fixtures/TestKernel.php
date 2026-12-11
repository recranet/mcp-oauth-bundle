<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\AI\McpBundle\McpBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Recranet\McpOauthBundle\McpOauthBundle;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new TwigBundle();
        yield new McpBundle();
        yield new McpOauthBundle();
    }

    public function getProjectDir(): string
    {
        return \dirname(__DIR__, 2);
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => 'test',
            'test' => true,
            'http_method_override' => false,
            'php_errors' => ['log' => true],
            'router' => ['utf8' => true],
            'http_client' => ['default_options' => ['timeout' => 1]],
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
            'csrf_protection' => true,
            'handle_all_throwables' => true,
        ]);
        $mainFirewall = ['pattern' => '^/', 'security' => false];
        $accessControl = [];
        if ('firewall_login' === $this->environment) {
            $mainFirewall = ['pattern' => '^/', 'lazy' => true, 'form_login' => ['login_path' => 'app_login', 'check_path' => 'app_login']];
            $accessControl = [['path' => '^/oauth2/authorize', 'roles' => 'IS_AUTHENTICATED_REMEMBERED']];
        }
        $firewalls = ['main' => $mainFirewall];
        if ('scope_policy' === $this->environment) {
            $firewalls = ['mcp' => ['pattern' => '^/_mcp', 'stateless' => true, 'custom_authenticators' => [ScopeHeaderAuthenticator::class]]] + $firewalls;
        }
        $container->extension('security', [
            'providers' => ['users' => ['memory' => ['users' => []]]],
            'firewalls' => $firewalls,
            'access_control' => $accessControl,
        ]);
        $container->extension('twig', [
            'default_path' => '%kernel.project_dir%/templates',
        ]);
        $container->extension('mcp', [
            'servers' => [
                'default' => [
                    'transports' => ['http' => true],
                    'http' => ['path' => '/_mcp'],
                    'registry' => '*',
                ],
            ],
        ]);
        $mcpOauthConfig = [
            'public_base_url' => 'https://mcp.example.test',
        ];
        if ('login_route' === $this->environment) {
            $mcpOauthConfig['login_route'] = 'app_login';
        }
        if ('dcr_hardened' === $this->environment) {
            $container->extension('framework', [
                'cache' => [
                    'pools' => ['cache.test_rate_limiter' => ['adapter' => 'cache.adapter.filesystem']],
                ],
                'rate_limiter' => [
                    'mcp_oauth_register' => [
                        'policy' => 'fixed_window',
                        'limit' => 2,
                        'interval' => '1 hour',
                        'cache_pool' => 'cache.test_rate_limiter',
                    ],
                ],
            ]);
            $mcpOauthConfig['dcr'] = [
                'redirect_uri_schemes' => ['com.example.app'],
                'rate_limiter' => 'mcp_oauth_register',
            ];
        }
        if ('resource_paths' === $this->environment) {
            $mcpOauthConfig['resource_paths'] = ['/api/_mcp'];
        }
        if ('scope_policy' === $this->environment) {
            $mcpOauthConfig['scopes'] = ['mcp', 'files:read', 'files:write', 'files:admin', 'items:read'];
            $mcpOauthConfig['scope_policy'] = [
                'default' => ['mcp'],
                'implies' => ['files:admin' => ['files:read', 'files:write']],
            ];
            $container->services()
                ->set(ScopeHeaderAuthenticator::class)
                ->set(FileTools::class)
                    ->autoconfigure()
                ->set(ListItemsTool::class)
                    ->autoconfigure();
        }
        $container->extension('mcp_oauth', $mcpOauthConfig);
        $container->services()
            ->set(UnauthorizedProbeController::class)
                ->public()
            ->set(DummyLoginController::class)
                ->public()
            ->set(McpEndpointController::class)
                ->public()
            ->set(ForwardingConsentController::class)
                ->autowire()
                ->public()
            ->set('league.oauth2_server.controller.authorization', LeagueEndpointController::class)
                ->public()
            ->set('league.oauth2_server.controller.token', LeagueEndpointController::class)
                ->public()
            ->set(InMemoryClientManager::class)
            ->alias(ClientManagerInterface::class, InMemoryClientManager::class)
            ->set('league.oauth2_server.password_hasher', NativePasswordHasher::class);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        if ('split_routes' === $this->environment) {
            $routes->import('@McpOauthBundle/config/routes/protected_resource_metadata.yaml');
        } else {
            $routes->import('@McpOauthBundle/config/routes.yaml');
        }
        $routes->add('app_login', '/login')->controller(DummyLoginController::class);
        $routes->add('oauth2_authorize', '/oauth2/authorize')->controller(['league.oauth2_server.controller.authorization', 'indexAction']);
        $routes->add('oauth2_token', '/oauth2/token')->controller(['league.oauth2_server.controller.token', 'indexAction'])->methods(['POST']);
        $routes->add('app_consent', '/app/consent')->controller(ForwardingConsentController::class)->methods(['POST']);
        $routes->add('mcp_probe_prefixed', '/api/_mcp')->controller(UnauthorizedProbeController::class)->methods(['GET']);
        $routes->add('mcp_probe', '/_mcp')->controller(UnauthorizedProbeController::class)->methods(['GET']);
        $routes->add('mcp_endpoint', '/_mcp')->controller(McpEndpointController::class)->methods(['POST']);
    }
}

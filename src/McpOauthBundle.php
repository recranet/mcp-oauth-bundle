<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle;

use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\DependencyInjection\IsGrantedToolPass;
use Recranet\McpOauthBundle\DependencyInjection\LeagueClientClassPass;
use Recranet\McpOauthBundle\DependencyInjection\McpHttpPathPass;
use Recranet\McpOauthBundle\DependencyInjection\PublicBaseUrlPass;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\OAuth\ChallengeScopeProviderInterface;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

final class McpOauthBundle extends AbstractBundle
{
    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->import('../config/definition.php');
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $prefix = rtrim((string) $config['authorization_prefix'], '/');
        $builder->setParameter('mcp_oauth.authorization_prefix', $prefix);

        $builder->register(McpOauthSettings::class)
            ->setArguments([
                '$resourcePaths' => McpHttpPathPass::normalizePaths($config['resource_paths']),
                '$scopes' => $config['scopes'],
                '$cimdEnabled' => $config['cimd']['enabled'],
                '$trustedDomains' => $config['cimd']['trusted_domains'],
                '$resourceIndicators' => $config['resource_indicators'],
                '$issuerIdentification' => $config['issuer_identification'],
                '$publicBaseUrl' => $config['public_base_url'],
            ]);

        $container->import('../config/services.yaml');

        $container->services()->alias(ChallengeScopeProviderInterface::class, $config['challenge_scope_provider']);

        $consent = $config['consent'];
        $container->services()->alias(ConsentEntryPointInterface::class, $consent['entry_point']);
        if ($consent['enabled']) {
            $container->services()
                ->get(ConsentListener::class)
                ->arg('$autoApprove', $consent['auto_approve']);
        } else {
            $builder->removeDefinition(ConsentListener::class);
        }
    }

    public function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new McpHttpPathPass());
        $container->addCompilerPass(new LeagueClientClassPass());
        $container->addCompilerPass(new PublicBaseUrlPass());
        $container->addCompilerPass(new IsGrantedToolPass(), priority: -10);
    }
}

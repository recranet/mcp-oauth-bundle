<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle;

use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use Recranet\McpOauthBundle\Attribute\RequiresScope;
use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\DependencyInjection\LeagueClientClassPass;
use Recranet\McpOauthBundle\DependencyInjection\McpHttpPathPass;
use Recranet\McpOauthBundle\DependencyInjection\PublicBaseUrlPass;
use Recranet\McpOauthBundle\DependencyInjection\ScopePolicyPass;
use Recranet\McpOauthBundle\EventListener\ConsentListener;
use Recranet\McpOauthBundle\EventListener\ScopePolicyListener;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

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

        $consent = $config['consent'];
        $container->services()->alias(ConsentEntryPointInterface::class, $consent['entry_point']);
        if ($consent['enabled']) {
            $container->services()
                ->get(ConsentListener::class)
                ->arg('$autoApprove', $consent['auto_approve']);
        } else {
            $builder->removeDefinition(ConsentListener::class);
        }

        $builder->registerAttributeForAutoconfiguration(
            RequiresScope::class,
            static function (ChildDefinition $definition, RequiresScope $attribute, \ReflectionClass|\ReflectionMethod $reflector): void {
                $definition->addTag(ScopePolicyPass::TAG, $reflector instanceof \ReflectionMethod ? ['method' => $reflector->getName()] : []);
            },
        );

        $scopePolicy = $config['scope_policy'];
        if ($scopePolicy['enabled']) {
            if (!class_exists(ScopePolicy::class)) {
                throw new \LogicException('The "mcp_oauth.scope_policy" option requires mcp/sdk 0.9 or later. Run "composer require symfony/mcp-bundle:^0.15".');
            }

            $builder->register(ScopePolicyPass::SCOPE_POLICY, ScopePolicy::class)
                ->setArguments([
                    '$default' => $scopePolicy['default'],
                    '$methods' => $scopePolicy['methods'],
                    '$tools' => $scopePolicy['tools'],
                    '$implies' => $scopePolicy['implies'],
                ]);
            $container->services()
                ->get(ScopePolicyListener::class)
                ->arg('$scopePolicy', service(ScopePolicyPass::SCOPE_POLICY));
        } else {
            $builder->removeDefinition(ScopePolicyListener::class);
        }
    }

    public function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new McpHttpPathPass());
        $container->addCompilerPass(new LeagueClientClassPass());
        $container->addCompilerPass(new PublicBaseUrlPass());
        $container->addCompilerPass(new ScopePolicyPass());
    }
}

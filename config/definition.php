<?php

declare(strict_types=1);

use Recranet\McpOauthBundle\Consent\PageConsentEntryPoint;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;

return static function (DefinitionConfigurator $definition): void {
    $definition
        ->rootNode()
            ->children()
                ->scalarNode('authorization_prefix')
                    ->defaultValue('/oauth2')
                    ->cannotBeEmpty()
                ->end()
                ->arrayNode('scopes')
                    ->scalarPrototype()->end()
                    ->defaultValue(['mcp'])
                    ->info('Advertised in scopes_supported and in the WWW-Authenticate challenge, and set on the clients that CIMD and DCR create.')
                ->end()
                ->scalarNode('login_route')
                    ->defaultNull()
                    ->setDeprecated('recranet/mcp-oauth-bundle', '2.0', 'The "%node%" option at path "%path%" is deprecated, require login on League\'s authorize route in access_control so the firewall entry point starts the login.')
                    ->info('Symfony route name for the application login page, not a URL.')
                ->end()
                ->scalarNode('redirect_query_param')
                    ->defaultValue('_target_path')
                    ->cannotBeEmpty()
                    ->setDeprecated('recranet/mcp-oauth-bundle', '2.0', 'The "%node%" option at path "%path%" is deprecated, require login on League\'s authorize route in access_control so the firewall entry point starts the login.')
                    ->info('Query parameter appended to the login URL with the MCP authorize request URI.')
                ->end()
                ->arrayNode('consent')
                    ->info('Asks the user to approve MCP authorize requests. Set to false when the app decides in its own AuthorizationRequestResolveEvent listener.')
                    ->canBeDisabled()
                    ->beforeNormalization()
                        ->ifInArray(['page', 'auto'])
                        ->then(static function (string $mode): array {
                            if ('auto' === $mode) {
                                trigger_deprecation('recranet/mcp-oauth-bundle', '2.0', 'Setting "mcp_oauth.consent" to "auto" is deprecated, set "mcp_oauth.consent.auto_approve" to true instead.');

                                return ['auto_approve' => true];
                            }

                            trigger_deprecation('recranet/mcp-oauth-bundle', '2.0', 'Setting "mcp_oauth.consent" to "page" is deprecated, remove the option to use the consent page.');

                            return [];
                        })
                    ->end()
                    ->children()
                        ->scalarNode('entry_point')
                            ->defaultValue(PageConsentEntryPoint::class)
                            ->cannotBeEmpty()
                            ->info('Service id of the Recranet\\McpOauthBundle\\Consent\\ConsentEntryPointInterface that asks the user for consent.')
                        ->end()
                        ->booleanNode('auto_approve')
                            ->defaultFalse()
                            ->info('Approve MCP authorize requests after login without asking the user.')
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('cimd')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('enabled')->defaultTrue()->end()
                        ->arrayNode('trusted_domains')
                            ->scalarPrototype()->end()
                            ->defaultValue(['claude.ai', 'vscode.dev', 'cursor.com'])
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('dcr')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('enabled')->defaultTrue()->end()
                        ->arrayNode('redirect_uri_schemes')
                            ->info('Custom (non-http) redirect URI schemes accepted at registration, e.g. native app schemes like "com.example.app". https and loopback http are always accepted.')
                            ->scalarPrototype()
                                ->validate()
                                    ->ifTrue(static fn (mixed $scheme): bool => !\is_string($scheme)
                                        || 1 !== preg_match('/^[a-z][a-z0-9+.-]*$/', $scheme)
                                        || \in_array($scheme, ['http', 'https', 'javascript', 'data', 'file', 'vbscript', 'blob', 'about'], true))
                                    ->thenInvalid('Invalid DCR redirect URI scheme %s: use a lowercase custom scheme; http, https, javascript, data, file, vbscript, blob and about are not allowed.')
                                ->end()
                            ->end()
                            ->defaultValue([])
                        ->end()
                        ->scalarNode('rate_limiter')
                            ->defaultNull()
                            ->info('Name of a framework.rate_limiter limiter applied to registrations per client IP. Requires symfony/rate-limiter.')
                        ->end()
                    ->end()
                ->end()
                ->booleanNode('resource_indicators')->defaultTrue()->end()
                ->booleanNode('issuer_identification')->defaultTrue()->end()
                ->scalarNode('public_base_url')
                    ->defaultNull()
                    ->info('Absolute origin used as OAuth issuer and MCP resource base. Required unless framework.trusted_hosts is set, in which case it defaults to the current request.')
                ->end()
            ->end()
        ->end()
    ;
};

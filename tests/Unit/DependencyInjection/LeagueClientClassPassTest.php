<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\DependencyInjection;

use League\Bundle\OAuth2ServerBundle\DependencyInjection\LeagueOAuth2ServerExtension;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use Recranet\McpOauthBundle\DependencyInjection\LeagueClientClassPass;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\Tests\Fixtures\CustomClient;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\LogicException;

final class LeagueClientClassPassTest extends TestCase
{
    public function testUsesTheConfiguredClientClass(): void
    {
        self::assertSame(CustomClient::class, LeagueClientClassPass::clientClassFromConfig([
            'client' => ['classname' => CustomClient::class],
        ]));
    }

    public function testUsesLeagueClientWhenNoClassIsConfigured(): void
    {
        self::assertSame(Client::class, LeagueClientClassPass::clientClassFromConfig([]));
    }

    public function testRejectsAClassThatIsNotALeagueClient(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('client.classname');

        LeagueClientClassPass::clientClassFromConfig(['client' => ['classname' => \stdClass::class]]);
    }

    public function testUsesLeagueClientWhenLeagueIsNotRegistered(): void
    {
        $container = new ContainerBuilder();
        $container->register(LeagueClientSynchronizer::class, LeagueClientSynchronizer::class);

        (new LeagueClientClassPass())->process($container);

        self::assertSame(Client::class, $container->getDefinition(LeagueClientSynchronizer::class)->getArgument('$clientClass'));
    }

    public function testReadsTheClientClassFromTheLeagueConfig(): void
    {
        $container = new ContainerBuilder();
        $container->registerExtension(new LeagueOAuth2ServerExtension());
        $container->loadFromExtension('league_oauth2_server', [
            'authorization_server' => [
                'private_key' => '/keys/private.pem',
                'encryption_key' => 'secret',
            ],
            'resource_server' => ['public_key' => '/keys/public.pem'],
            'scopes' => ['available' => ['mcp'], 'default' => ['mcp']],
            'persistence' => ['in_memory' => null],
            'client' => ['classname' => CustomClient::class],
        ]);
        $container->register(LeagueClientSynchronizer::class, LeagueClientSynchronizer::class);

        (new LeagueClientClassPass())->process($container);

        self::assertSame(CustomClient::class, $container->getDefinition(LeagueClientSynchronizer::class)->getArgument('$clientClass'));
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataDocument;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\Tests\Fixtures\CustomClient;
use Recranet\McpOauthBundle\Tests\Fixtures\InMemoryClientManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final class LeagueClientSynchronizerTest extends TestCase
{
    public function testPersistsConfidentialDcrClientAndReturnsPlainSecret(): void
    {
        $manager = $this->createMock(ClientManagerInterface::class);
        $passwordHasher = $this->createMock(PasswordHasherInterface::class);
        $passwordHasher->expects(self::once())
            ->method('hash')
            ->with(self::callback(static fn (string $secret): bool => 1 === preg_match('/^[a-f0-9]{64}$/', $secret)))
            ->willReturn('hashed-secret');

        $manager->expects(self::once())
            ->method('save')
            ->with(self::callback(static function (ClientInterface $client): bool {
                self::assertTrue($client->isConfidential());
                self::assertSame('hashed-secret', $client->getSecret());

                return true;
            }));

        $synchronizer = new LeagueClientSynchronizer(
            $this->settings(),
            $manager,
            $passwordHasher,
        );

        $credentials = $synchronizer->persistFromDcr(
            'Claude',
            ['https://claude.ai/api/mcp/auth_callback'],
            'client_secret_post',
            ['authorization_code', 'refresh_token'],
            ['mcp'],
        );

        self::assertMatchesRegularExpression('/^[a-f0-9]{32}$/', $credentials['client_id']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $credentials['client_secret']);
        self::assertNotSame('hashed-secret', $credentials['client_secret']);
    }

    public function testPersistsPublicDcrClientWithoutSecret(): void
    {
        $manager = $this->createMock(ClientManagerInterface::class);
        $passwordHasher = $this->createMock(PasswordHasherInterface::class);
        $passwordHasher->expects(self::never())->method('hash');
        $manager->expects(self::once())
            ->method('save')
            ->with(self::callback(static function (ClientInterface $client): bool {
                self::assertFalse($client->isConfidential());
                self::assertNull($client->getSecret());

                return true;
            }));

        $synchronizer = new LeagueClientSynchronizer(
            $this->settings(),
            $manager,
            $passwordHasher,
        );

        $credentials = $synchronizer->persistFromDcr(
            'Cursor',
            ['http://127.0.0.1:3000/callback'],
            'none',
            ['authorization_code', 'refresh_token'],
            ['mcp'],
        );

        self::assertNull($credentials['client_secret']);
    }

    public function testCreatesCimdClientWithTheConfiguredClientClass(): void
    {
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn(null);
        $manager->expects(self::once())
            ->method('save')
            ->with(self::isInstanceOf(CustomClient::class));

        $synchronizer = new LeagueClientSynchronizer($this->settings(), $manager, null, CustomClient::class);

        $synchronizer->persistFromCimd(
            'https://claude.ai/oauth/client-metadata.json',
            new ClientIdMetadataDocument('https://claude.ai/oauth/client-metadata.json', 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );
    }

    public function testCreatesDcrClientWithTheConfiguredClientClass(): void
    {
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->expects(self::once())
            ->method('save')
            ->with(self::isInstanceOf(CustomClient::class));

        $synchronizer = new LeagueClientSynchronizer($this->settings(), $manager, null, CustomClient::class);

        $synchronizer->persistFromDcr('Cursor', ['http://127.0.0.1:3000/callback'], 'none', ['authorization_code'], ['mcp']);
    }

    public function testDoesNotSaveAStoredCimdClientThatMatchesTheDocument(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $client = new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/api/mcp/auth_callback'));
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn($client);
        $manager->expects(self::never())->method('save');

        (new LeagueClientSynchronizer($this->settings(), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );
    }

    public function testSavesAStoredCimdClientWhoseRedirectUrisChanged(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $client = new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/old'), new RedirectUri('https://claude.ai/api/mcp/auth_callback'));
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn($client);
        $manager->expects(self::once())->method('save')->with($client);

        (new LeagueClientSynchronizer($this->settings(), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );

        self::assertCount(1, $client->getRedirectUris());
    }

    public function testFindsAStoredCimdClientByItsUrl(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $manager = new InMemoryClientManager();
        $synchronizer = new LeagueClientSynchronizer($this->settings(), $manager);

        self::assertFalse($synchronizer->hasCimdClient($url));
        $manager->save(new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null));
        self::assertTrue($synchronizer->hasCimdClient($url));
        self::assertFalse((new LeagueClientSynchronizer($this->settings()))->hasCimdClient($url));
    }

    public function testHashClientIdFitsLeagueIdentifierColumn(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $hash = LeagueClientSynchronizer::hashClientId($url);

        self::assertSame(32, \strlen($hash));
        self::assertSame($hash, LeagueClientSynchronizer::hashClientId($url));
        self::assertNotSame($hash, LeagueClientSynchronizer::hashClientId($url.'/other'));
    }

    private function settings(): McpOauthSettings
    {
        return new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: null,
        );
    }
}

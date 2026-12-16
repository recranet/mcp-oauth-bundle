<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataDocument;
use Recranet\McpOauthBundle\Event\CimdClientAuthorizeEvent;
use Recranet\McpOauthBundle\Event\CimdClientSaveEvent;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\Tests\Fixtures\CustomClient;
use Recranet\McpOauthBundle\Tests\Fixtures\InMemoryClientManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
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
            new EventDispatcher(),
            $passwordHasher,
            $manager,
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
            new EventDispatcher(),
            $passwordHasher,
            $manager,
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

        $synchronizer = new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager, CustomClient::class);

        $synchronizer->persistFromCimd(
            'https://claude.ai/oauth/client-metadata.json',
            new ClientIdMetadataDocument('https://claude.ai/oauth/client-metadata.json', 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );
    }

    public function testAsksToRetryWhenAConcurrentRequestStoredTheClientFirst(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $failure = new \RuntimeException('Duplicate entry');
        $manager = self::createStub(ClientManagerInterface::class);
        $manager->method('find')->willReturnOnConsecutiveCalls(null, new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null));
        $manager->method('save')->willThrowException($failure);
        $synchronizer = new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager);

        try {
            $synchronizer->persistFromCimd($url, new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']));
            self::fail('The save failure must not be ignored.');
        } catch (ServiceUnavailableHttpException $e) {
            self::assertSame(503, $e->getStatusCode());
            self::assertSame(['Retry-After' => 1], $e->getHeaders());
            self::assertSame($failure, $e->getPrevious());
        }
    }

    public function testRethrowsASaveFailureWhenNoOtherRequestStoredTheClient(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $failure = new \RuntimeException('Connection lost');
        $manager = self::createStub(ClientManagerInterface::class);
        $manager->method('find')->willReturn(null);
        $manager->method('save')->willThrowException($failure);
        $synchronizer = new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager);

        $this->expectExceptionObject($failure);

        $synchronizer->persistFromCimd($url, new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']));
    }

    public function testCreatesDcrClientWithTheConfiguredClientClass(): void
    {
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->expects(self::once())
            ->method('save')
            ->with(self::isInstanceOf(CustomClient::class));

        $synchronizer = new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager, CustomClient::class);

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

        (new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd(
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

        (new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );

        self::assertCount(1, $client->getRedirectUris());
    }

    public function testDispatchesAnEventBeforeSavingANewCimdClient(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $document = new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']);
        $calls = [];
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientSaveEvent::class, static function (CimdClientSaveEvent $event) use (&$calls, $url, $document): void {
            self::assertTrue($event->isNew());
            self::assertSame($url, $event->getClientIdUrl());
            self::assertSame($document, $event->getDocument());
            self::assertSame(LeagueClientSynchronizer::hashClientId($url), $event->getClient()->getIdentifier());
            self::assertSame(['https://claude.ai/api/mcp/auth_callback'], array_map(strval(...), $event->getClient()->getRedirectUris()));
            $event->getClient()->setScopes(new Scope('items:read'));
            $calls[] = 'event';
        });
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn(null);
        $manager->expects(self::once())->method('save')->willReturnCallback(static function (ClientInterface $client) use (&$calls): void {
            self::assertSame(['items:read'], array_map(strval(...), $client->getScopes()));
            $calls[] = 'save';
        });

        (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd($url, $document);

        self::assertSame(['event', 'save'], $calls);
    }

    public function testDispatchesAnEventBeforeSavingAnUpdatedCimdClient(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $client = new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/old'));
        $calls = [];
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientSaveEvent::class, static function (CimdClientSaveEvent $event) use (&$calls, $client): void {
            self::assertFalse($event->isNew());
            self::assertSame($client, $event->getClient());
            self::assertSame(['https://claude.ai/api/mcp/auth_callback'], array_map(strval(...), $event->getClient()->getRedirectUris()));
            $calls[] = 'event';
        });
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn($client);
        $manager->expects(self::once())->method('save')->willReturnCallback(static function () use (&$calls): void {
            $calls[] = 'save';
        });

        (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );

        self::assertSame(['event', 'save'], $calls);
    }

    public function testDispatchesNoEventWhenTheStoredCimdClientIsUnchanged(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $client = new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/api/mcp/auth_callback'));
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientSaveEvent::class, static function (): void {
            self::fail('An unchanged client is not saved, so no event is dispatched.');
        });
        $manager = self::createStub(ClientManagerInterface::class);
        $manager->method('find')->willReturn($client);

        (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );

        self::assertSame('Claude', $client->getName());
    }

    public function testDispatchesTheAuthorizeEventAfterSavingANewCimdClient(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $document = new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback'], 'https://claude.ai/logo.png');
        $calls = [];
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientAuthorizeEvent::class, static function (CimdClientAuthorizeEvent $event) use (&$calls, $url, $document): void {
            self::assertSame(LeagueClientSynchronizer::hashClientId($url), $event->getClientIdentifier());
            self::assertSame($url, $event->getClientIdUrl());
            self::assertSame($document, $event->getDocument());
            $calls[] = 'authorize';
        });
        $manager = $this->createMock(ClientManagerInterface::class);
        $manager->method('find')->willReturn(null);
        $manager->expects(self::once())->method('save')->willReturnCallback(static function () use (&$calls): void {
            $calls[] = 'save';
        });

        (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd($url, $document);

        self::assertSame(['save', 'authorize'], $calls);
    }

    public function testDispatchesTheAuthorizeEventForAnUnchangedStoredCimdClient(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $client = new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null);
        $client->setRedirectUris(new RedirectUri('https://claude.ai/api/mcp/auth_callback'));
        $events = [];
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientAuthorizeEvent::class, static function (CimdClientAuthorizeEvent $event) use (&$events): void {
            $events[] = $event;
        });
        $manager = self::createStub(ClientManagerInterface::class);
        $manager->method('find')->willReturn($client);

        (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), $manager))->persistFromCimd(
            $url,
            new ClientIdMetadataDocument($url, 'Claude', ['https://claude.ai/api/mcp/auth_callback']),
        );

        self::assertCount(1, $events);
    }

    public function testDispatchesNoCimdEventForDcrClients(): void
    {
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(CimdClientSaveEvent::class, static function (): void {
            self::fail('DCR clients do not get the CIMD event.');
        });

        $credentials = (new LeagueClientSynchronizer($this->settings(), $dispatcher, self::createStub(PasswordHasherInterface::class), new InMemoryClientManager()))
            ->persistFromDcr('Claude', ['https://claude.ai/api/mcp/auth_callback'], 'none', ['authorization_code'], ['mcp']);

        self::assertNull($credentials['client_secret']);
    }

    public function testFindsAStoredCimdClientByItsUrl(): void
    {
        $url = 'https://claude.ai/oauth/client-metadata.json';
        $manager = new InMemoryClientManager();
        $synchronizer = new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class), $manager);

        self::assertFalse($synchronizer->hasCimdClient($url));
        $manager->save(new Client('Claude', LeagueClientSynchronizer::hashClientId($url), null));
        self::assertTrue($synchronizer->hasCimdClient($url));
        self::assertFalse((new LeagueClientSynchronizer($this->settings(), new EventDispatcher(), self::createStub(PasswordHasherInterface::class)))->hasCimdClient($url));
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

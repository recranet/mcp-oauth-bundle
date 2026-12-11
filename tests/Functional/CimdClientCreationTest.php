<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class CimdClientCreationTest extends WebTestCase
{
    private const CLIENT_ID = 'https://claude.ai/oauth/client-metadata.json';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testAnonymousAuthorizeIsSentToLoginWithoutCreatingAClient(): void
    {
        $client = self::createClient(['environment' => 'firewall_login']);
        $client->request('GET', '/oauth2/authorize?'.http_build_query(['resource' => 'https://mcp.example.test/_mcp', 'client_id' => self::CLIENT_ID]));

        self::assertResponseRedirects('http://localhost/login');
        self::assertNull($this->clientManager()->find(LeagueClientSynchronizer::hashClientId(self::CLIENT_ID)));
    }

    public function testTokenRejectsAnUnknownCimdClient(): void
    {
        $client = self::createClient();
        $client->request('POST', '/oauth2/token', ['grant_type' => 'authorization_code', 'resource' => 'https://mcp.example.test/_mcp', 'client_id' => self::CLIENT_ID]);

        self::assertResponseStatusCodeSame(400);
        self::assertStringContainsString('invalid_client', (string) $client->getResponse()->getContent());
        self::assertNull($this->clientManager()->find(LeagueClientSynchronizer::hashClientId(self::CLIENT_ID)));
    }

    private function clientManager(): ClientManagerInterface
    {
        $clientManager = self::getContainer()->get(ClientManagerInterface::class);
        \assert($clientManager instanceof ClientManagerInterface);

        return $clientManager;
    }
}

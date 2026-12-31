<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class LoginTest extends WebTestCase
{
    private const AUTHORIZE_URI = '/oauth2/authorize?resource=https%3A%2F%2Fmcp.example.test%2F_mcp&scope=mcp';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testFirewallEntryPointSendsAnonymousUsersToLogin(): void
    {
        $client = self::createClient(['environment' => 'firewall_login']);
        $client->request('GET', self::AUTHORIZE_URI);

        self::assertResponseRedirects('http://localhost/login');
        self::assertSame(
            'http://localhost'.self::AUTHORIZE_URI,
            $client->getRequest()->getSession()->get('_security.main.target_path'),
        );
    }

    public function testLeavesTheLoginToTheFirewall(): void
    {
        $client = self::createClient();
        $client->request('GET', self::AUTHORIZE_URI);

        self::assertResponseIsSuccessful();
        self::assertSame('league', $client->getResponse()->getContent());
    }
}

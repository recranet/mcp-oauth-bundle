<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ForwardedAuthorizeTest extends WebTestCase
{
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testAddsIssWhenTheAppForwardsItsConsentToLeague(): void
    {
        $client = self::createClient();
        $client->request('POST', '/app/consent?'.http_build_query([
            'resource' => 'https://mcp.example.test/_mcp',
            'redirect_uri' => 'https://claude.ai/api/mcp/auth_callback',
        ]));

        self::assertResponseRedirects();
        self::assertSame(
            'https://claude.ai/api/mcp/auth_callback?code=abc&iss=https%3A%2F%2Fmcp.example.test',
            $client->getResponse()->headers->get('Location'),
        );
    }

    public function testLeavesNonMcpForwardsAlone(): void
    {
        $client = self::createClient();
        $client->request('POST', '/app/consent?'.http_build_query([
            'scope' => 'mcp',
            'redirect_uri' => 'https://example.com/callback',
        ]));

        self::assertSame('https://example.com/callback?code=abc', $client->getResponse()->headers->get('Location'));
    }
}

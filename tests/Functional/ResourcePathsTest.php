<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ResourcePathsTest extends WebTestCase
{
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testConfiguredResourcePathsReplaceTheMcpBundlePaths(): void
    {
        $client = self::createClient(['environment' => 'resource_paths']);

        $client->request('GET', '/api/_mcp');
        self::assertResponseStatusCodeSame(401);
        self::assertStringContainsString(
            'resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/api/_mcp"',
            (string) $client->getResponse()->headers->get('WWW-Authenticate'),
        );

        $client->request('GET', '/_mcp');
        self::assertFalse($client->getResponse()->headers->has('WWW-Authenticate'));

        $client->request('GET', '/.well-known/oauth-protected-resource/api/_mcp');
        $payload = json_decode((string) $client->getResponse()->getContent(), true, 512, \JSON_THROW_ON_ERROR);
        self::assertSame('https://mcp.example.test/api/_mcp', $payload['resource']);
    }
}

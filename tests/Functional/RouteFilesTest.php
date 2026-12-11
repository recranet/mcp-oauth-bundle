<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Routing\RouterInterface;

final class RouteFilesTest extends WebTestCase
{
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testAllInOneFileKeepsEveryRoute(): void
    {
        self::bootKernel();
        $routes = self::getContainer()->get(RouterInterface::class)->getRouteCollection();

        foreach (['mcp_oauth_as_metadata', 'mcp_oauth_as_metadata_path', 'mcp_oauth_prm', 'mcp_oauth_prm_path', 'mcp_oauth_register', 'mcp_oauth_consent'] as $name) {
            self::assertNotNull($routes->get($name), $name);
        }
    }

    public function testAppCanImportOnlyTheProtectedResourceMetadata(): void
    {
        $client = self::createClient(['environment' => 'split_routes']);

        $client->request('GET', '/.well-known/oauth-protected-resource/_mcp');
        self::assertResponseIsSuccessful();

        $client->request('GET', '/.well-known/oauth-authorization-server');
        self::assertResponseStatusCodeSame(404);

        $client->request('GET', '/oauth2/consent');
        self::assertResponseStatusCodeSame(404);
    }
}

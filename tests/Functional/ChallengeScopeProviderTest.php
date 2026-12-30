<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ChallengeScopeProviderTest extends WebTestCase
{
    private const RESOURCE_METADATA = 'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp"';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    /**
     * @return iterable<string, array{string, list<string>, string}>
     */
    public static function deniedCalls(): iterable
    {
        yield 'one attribute' => ['mcp', ['read_file'], 'files:read'];
        yield 'attributes on the class and the method' => ['mcp', ['deleteFile'], 'files:read files:write'];
        yield 'only the denied one of two attributes' => ['mcp files:read', ['deleteFile'], 'files:write'];
        yield 'every denied call of a batch' => ['mcp', ['ping', 'read_file', 'deleteFile', 'ListItemsTool'], 'files:read files:write items:read'];
        yield 'access_control' => ['files:read', ['read_file'], 'mcp'];
    }

    /**
     * @param list<string> $tools
     */
    #[DataProvider('deniedCalls')]
    public function testNamesTheScopesOfEveryDeniedAttribute(string $granted, array $tools, string $challenged): void
    {
        $client = self::createClient(['environment' => 'challenge_scope_provider']);
        $this->call($client, $tools, ['HTTP_X_TEST_SCOPES' => $granted]);

        self::assertResponseStatusCodeSame(403);
        self::assertSame(self::RESOURCE_METADATA.', scope="'.$challenged.'", error="insufficient_scope"', $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testPassesNoDenialForAnAnonymousRequest(): void
    {
        $client = self::createClient(['environment' => 'challenge_scope_provider']);
        $this->call($client, ['read_file'], []);

        self::assertResponseStatusCodeSame(401);
        self::assertSame(self::RESOURCE_METADATA.', scope="mcp"', $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testNamesTheScopesForATokenOfAnotherResource(): void
    {
        $claims = rtrim(strtr(base64_encode('{"aud":"https://other.example.test"}'), '+/', '-_'), '=');
        $client = self::createClient(['environment' => 'challenge_scope_provider']);
        $this->call($client, ['read_file'], ['HTTP_X_TEST_SCOPES' => 'mcp', 'HTTP_AUTHORIZATION' => 'Bearer e30.'.$claims.'.c2ln']);

        self::assertResponseStatusCodeSame(401);
        self::assertSame(self::RESOURCE_METADATA.', scope="mcp", error="invalid_token"', $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    /**
     * @param list<string>          $tools
     * @param array<string, string> $server
     */
    private function call(KernelBrowser $client, array $tools, array $server): void
    {
        $messages = [];
        foreach ($tools as $id => $tool) {
            $messages[] = ['jsonrpc' => '2.0', 'id' => $id, 'method' => 'tools/call', 'params' => ['name' => $tool, 'arguments' => new \stdClass()]];
        }

        $server['HTTP_HOST'] = 'localhost';
        $server['CONTENT_TYPE'] = 'application/json';
        $client->request('POST', '/_mcp', server: $server, content: json_encode($messages, \JSON_THROW_ON_ERROR));
    }
}

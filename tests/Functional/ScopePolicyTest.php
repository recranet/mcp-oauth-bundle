<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ScopePolicyTest extends WebTestCase
{
    private const METADATA = 'resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp"';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    public function testAsksForEveryScopeTheToolCallNeeds(): void
    {
        $client = $this->call('mcp', self::toolCall('read_file'));

        self::assertResponseStatusCodeSame(403);
        self::assertSame('', $client->getResponse()->getContent());
        self::assertSame(
            'Bearer '.self::METADATA.', scope="mcp files:read", error="insufficient_scope"',
            $client->getResponse()->headers->get('WWW-Authenticate'),
        );
        self::assertSame('WWW-Authenticate', $client->getResponse()->headers->get('Access-Control-Expose-Headers'));
    }

    public function testChecksAnEncodedPathTheRouterMatches(): void
    {
        $client = self::createClient(['environment' => 'scope_policy']);
        $client->request('POST', '/%5Fmcp', server: ['HTTP_X_TEST_SCOPES' => 'mcp', 'CONTENT_TYPE' => 'application/json'], content: json_encode(self::toolCall('read_file'), \JSON_THROW_ON_ERROR));

        self::assertResponseStatusCodeSame(403);
        self::assertSame(
            'Bearer '.self::METADATA.', scope="mcp files:read", error="insufficient_scope"',
            $client->getResponse()->headers->get('WWW-Authenticate'),
        );
    }

    public function testLetsATokenWithTheScopesThrough(): void
    {
        $this->call('mcp files:read', self::toolCall('read_file'));

        self::assertResponseIsSuccessful();
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function toolsWithoutAName(): iterable
    {
        yield 'method' => ['deleteFile', 'mcp files:read files:write'];
        yield 'invokable class' => ['ListItemsTool', 'mcp items:read'];
    }

    #[DataProvider('toolsWithoutAName')]
    public function testNamesAToolAsMcpBundleDoes(string $tool, string $scopes): void
    {
        $client = $this->call('mcp', self::toolCall($tool));

        self::assertResponseStatusCodeSame(403);
        self::assertStringContainsString('scope="'.$scopes.'"', (string) $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testExpandsImpliedScopes(): void
    {
        $this->call('mcp files:admin', self::toolCall('deleteFile'));

        self::assertResponseIsSuccessful();
    }

    public function testAsksForTheDefaultScopesOnEveryRequest(): void
    {
        $client = $this->call('files:read', ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']);

        self::assertResponseStatusCodeSame(403);
        self::assertStringContainsString('scope="mcp"', (string) $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testAsksForTheScopesOfEveryMessageInABatch(): void
    {
        $client = $this->call('mcp', [
            ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list'],
            self::toolCall('deleteFile'),
        ]);

        self::assertResponseStatusCodeSame(403);
        self::assertStringContainsString('scope="mcp files:read files:write"', (string) $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testLeavesAnUnparsableBodyToTheMcpServer(): void
    {
        $client = self::createClient(['environment' => 'scope_policy']);
        $client->request('POST', '/_mcp', server: ['HTTP_X_TEST_SCOPES' => 'mcp', 'CONTENT_TYPE' => 'application/json'], content: '{"method": "tools/call", ');

        self::assertResponseIsSuccessful();
    }

    public function testLeavesRequestsWithoutAnOAuth2TokenToTheFirewall(): void
    {
        $client = self::createClient(['environment' => 'scope_policy']);
        $client->request('POST', '/_mcp', server: ['CONTENT_TYPE' => 'application/json'], content: json_encode(self::toolCall('read_file'), \JSON_THROW_ON_ERROR));

        self::assertResponseIsSuccessful();
    }

    /**
     * @param array<mixed> $payload
     */
    private function call(string $scopes, array $payload): KernelBrowser
    {
        $client = self::createClient(['environment' => 'scope_policy']);
        $client->request(
            'POST',
            '/_mcp',
            server: ['HTTP_X_TEST_SCOPES' => $scopes, 'CONTENT_TYPE' => 'application/json'],
            content: json_encode($payload, \JSON_THROW_ON_ERROR),
        );

        return $client;
    }

    /**
     * @return array<string, mixed>
     */
    private static function toolCall(string $name): array
    {
        return ['jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/call', 'params' => ['name' => $name, 'arguments' => []]];
    }
}

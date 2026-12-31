<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Recranet\McpOauthBundle\Tests\Fixtures\TestKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class IsGrantedToolTest extends WebTestCase
{
    private const CHALLENGE = 'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp", scope="mcp files:read files:write items:read", error="insufficient_scope"';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function deniedCalls(): iterable
    {
        yield 'attribute on the class' => ['mcp', 'read_file'];
        yield 'attribute on the class and the method, only the class granted' => ['mcp files:read', 'deleteFile'];
        yield 'attribute on the class and the method, only the method granted' => ['mcp files:write', 'deleteFile'];
        yield 'invokable tool without a name' => ['mcp', 'ListItemsTool'];
    }

    #[DataProvider('deniedCalls')]
    public function testDeniesATokenWithoutTheRole(string $scopes, string $tool): void
    {
        $client = self::createClient(['environment' => 'is_granted_tool']);
        $this->post($client, $scopes, self::toolCall($tool));

        self::assertResponseStatusCodeSame(403);
        self::assertSame(self::CHALLENGE, $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testDeniesABatchWithOneDeniedCall(): void
    {
        $client = self::createClient(['environment' => 'is_granted_tool']);
        $this->post($client, 'mcp', [self::toolCall('ping'), self::toolCall('read_file')]);

        self::assertResponseStatusCodeSame(403);
    }

    public function testDeniesACallOnAnEncodedPath(): void
    {
        $client = self::createClient(['environment' => 'is_granted_tool']);
        $this->post($client, 'mcp', self::toolCall('read_file'), path: '/%5Fmcp');

        self::assertResponseStatusCodeSame(403);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function grantedCalls(): iterable
    {
        yield 'class attribute' => ['mcp files:read', 'read_file', 'content'];
        yield 'class and method attribute' => ['files:read files:write', 'deleteFile', 'deleted'];
        yield 'no attribute' => ['mcp', 'ping', 'pong'];
    }

    #[DataProvider('grantedCalls')]
    public function testRunsAGrantedTool(string $scopes, string $tool, string $result): void
    {
        $client = self::createClient(['environment' => 'is_granted_tool']);
        $this->post($client, $scopes, ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize', 'params' => [
            'protocolVersion' => '2025-06-18',
            'capabilities' => new \stdClass(),
            'clientInfo' => ['name' => 'test', 'version' => '1.0'],
        ]]);
        self::assertResponseIsSuccessful();
        $sessionId = $client->getResponse()->headers->get('Mcp-Session-Id');
        $this->post($client, $scopes, ['jsonrpc' => '2.0', 'method' => 'notifications/initialized'], $sessionId);
        $this->post($client, $scopes, self::toolCall($tool), $sessionId);

        self::assertResponseIsSuccessful();
        self::assertStringContainsString($result, (string) $client->getInternalResponse()->getContent());
    }

    public function testLeavesAnUnparsableBodyToTheMcpServer(): void
    {
        $client = self::createClient(['environment' => 'is_granted_tool']);
        $client->request('POST', '/_mcp', server: self::server('mcp', null), content: '{"method": "tools/call", ');

        self::assertNotSame(403, $client->getResponse()->getStatusCode());
        self::assertStringContainsString('-32700', (string) $client->getInternalResponse()->getContent());
    }

    /**
     * @param array<mixed> $payload
     */
    private function post(KernelBrowser $client, string $scopes, array $payload, ?string $sessionId = null, string $path = '/_mcp'): void
    {
        $client->request('POST', $path, server: self::server($scopes, $sessionId), content: json_encode($payload, \JSON_THROW_ON_ERROR));
    }

    /**
     * @return array<string, string>
     */
    private static function server(string $scopes, ?string $sessionId): array
    {
        $server = [
            'HTTP_HOST' => 'localhost',
            'HTTP_X_TEST_SCOPES' => $scopes,
            'HTTP_ACCEPT' => 'application/json, text/event-stream',
            'CONTENT_TYPE' => 'application/json',
        ];
        if (null !== $sessionId) {
            $server['HTTP_MCP_SESSION_ID'] = $sessionId;
        }

        return $server;
    }

    /**
     * @return array<string, mixed>
     */
    private static function toolCall(string $name): array
    {
        return ['jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/call', 'params' => ['name' => $name, 'arguments' => new \stdClass()]];
    }
}

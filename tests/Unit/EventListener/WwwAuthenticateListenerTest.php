<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use Recranet\McpOauthBundle\EventListener\WwwAuthenticateListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\OAuth\WwwAuthenticateHeader;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class WwwAuthenticateListenerTest extends TestCase
{
    public function testPointsAnUnauthorizedResponseAtTheProtectedResourceMetadata(): void
    {
        $response = $this->respond(new Response('', Response::HTTP_UNAUTHORIZED, ['WWW-Authenticate' => 'Bearer realm="api"']));

        self::assertSame(
            'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp", scope="mcp"',
            $response->headers->get('WWW-Authenticate'),
        );
    }

    public function testNamesTheScopesOnAForbiddenResponse(): void
    {
        $response = $this->respond(new Response('', Response::HTTP_FORBIDDEN));

        self::assertSame(
            'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/_mcp", scope="mcp", error="insufficient_scope"',
            $response->headers->get('WWW-Authenticate'),
        );
        self::assertSame('WWW-Authenticate', $response->headers->get('Access-Control-Expose-Headers'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function challengesWithResourceMetadata(): iterable
    {
        yield 'Symfony access_token' => ['Bearer realm="api",error="invalid_token",resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/api"'];
        yield 'first parameter' => ['Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/api"'];
        yield 'DPoP' => ['DPoP algs="ES256", RESOURCE_METADATA="https://mcp.example.test/.well-known/oauth-protected-resource/api"'];
    }

    #[DataProvider('challengesWithResourceMetadata')]
    public function testLeavesAChallengeWithResourceMetadataAsItIs(string $challenge): void
    {
        $response = $this->respond(new Response('', Response::HTTP_UNAUTHORIZED, ['WWW-Authenticate' => $challenge, 'Mcp-Session-Id' => 'abc']));

        self::assertSame([$challenge], $response->headers->all('WWW-Authenticate'));
        self::assertSame('WWW-Authenticate', $response->headers->get('Access-Control-Expose-Headers'));
        self::assertFalse($response->headers->has('Mcp-Session-Id'));
    }

    private function respond(Response $response): Response
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            scopes: ['mcp'],
            cimdEnabled: true,
            trustedDomains: [],
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();
        $issuerResolver = new IssuerResolver($settings, $canonical);
        $listener = new WwwAuthenticateListener($settings, $issuerResolver, new WwwAuthenticateHeader(), new McpRequestGuard($issuerResolver, $canonical));

        $listener(new ResponseEvent(
            self::createStub(HttpKernelInterface::class),
            Request::create('https://mcp.example.test/_mcp'),
            HttpKernelInterface::MAIN_REQUEST,
            $response,
        ));

        return $response;
    }
}

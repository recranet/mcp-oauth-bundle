<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use Recranet\McpOauthBundle\EventListener\WwwAuthenticateListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\ChallengeScopeProviderInterface;
use Recranet\McpOauthBundle\OAuth\ConfiguredChallengeScopeProvider;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\OAuth\WwwAuthenticateHeader;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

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

    /**
     * @return iterable<string, array{int, \Throwable|null, bool}>
     */
    public static function denials(): iterable
    {
        $denial = new AccessDeniedException();

        yield 'denied' => [Response::HTTP_FORBIDDEN, $denial, true];
        yield 'denied, wrapped in another exception' => [Response::HTTP_FORBIDDEN, new AccessDeniedHttpException('', $denial), true];
        yield 'denied, answered with a 401' => [Response::HTTP_UNAUTHORIZED, $denial, false];
        yield 'another exception' => [Response::HTTP_FORBIDDEN, new AccessDeniedHttpException(), false];
        yield 'no exception' => [Response::HTTP_FORBIDDEN, null, false];
    }

    #[DataProvider('denials')]
    public function testGivesTheProviderTheDenialOfAForbiddenResponse(int $status, ?\Throwable $throwable, bool $passed): void
    {
        $provider = $this->createMock(ChallengeScopeProviderInterface::class);
        $provider->expects(self::once())
            ->method('scopes')
            ->with(self::isInstanceOf(Request::class), $passed ? self::isInstanceOf(AccessDeniedException::class) : self::isNull())
            ->willReturn(['files:read']);

        $response = $this->respond(new Response('', $status), $provider, $throwable);

        self::assertStringContainsString('scope="files:read"', (string) $response->headers->get('WWW-Authenticate'));
    }

    private function respond(Response $response, ?ChallengeScopeProviderInterface $provider = null, ?\Throwable $throwable = null): Response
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
        $listener = new WwwAuthenticateListener($provider ?? new ConfiguredChallengeScopeProvider($settings), $issuerResolver, new WwwAuthenticateHeader(), new McpRequestGuard($issuerResolver, $canonical));

        $kernel = self::createStub(HttpKernelInterface::class);
        $request = Request::create('https://mcp.example.test/_mcp');
        if (null !== $throwable) {
            $listener->keepDenial(new ExceptionEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $throwable));
        }

        $listener(new ResponseEvent(
            $kernel,
            $request,
            HttpKernelInterface::MAIN_REQUEST,
            $response,
        ));

        return $response;
    }
}

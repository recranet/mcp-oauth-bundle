<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Recranet\McpOauthBundle\EventListener\PkceListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\User\UserInterface;

final class PkceListenerTest extends TestCase
{
    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
    private const MCP_AUTHORIZE_URI = '/oauth2/authorize?scope=mcp&resource=https%3A%2F%2Fmcp.example.test%2F_mcp';

    public function testAcceptsS256Challenge(): void
    {
        $this->expectNotToPerformAssertions();

        $this->listener(self::MCP_AUTHORIZE_URI)->__invoke($this->event(self::CHALLENGE, 'S256'));
    }

    public function testRejectsMissingChallengeEvenForConfidentialClients(): void
    {
        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(3);

        try {
            $this->listener(self::MCP_AUTHORIZE_URI)->__invoke($this->event(null, null));
        } catch (OAuthServerException $e) {
            self::assertSame('invalid_request', $e->getErrorType());
            self::assertSame('Code challenge must be provided for MCP clients.', $e->getHint());

            throw $e;
        }
    }

    public function testRejectsPlainChallenge(): void
    {
        $this->expectException(OAuthServerException::class);

        try {
            $this->listener(self::MCP_AUTHORIZE_URI)->__invoke($this->event(self::CHALLENGE, 'plain'));
        } catch (OAuthServerException $e) {
            self::assertSame('Code challenge method must be S256.', $e->getHint());

            throw $e;
        }
    }

    public function testRejectsMissingChallengeWhenResourceTargetsMcp(): void
    {
        $this->expectException(OAuthServerException::class);

        $this->listener('/oauth2/authorize?resource='.rawurlencode('https://mcp.example.test/_mcp'))
            ->__invoke($this->event(null, null));
    }

    public function testIgnoresAuthorizeRequestsWithoutMcpResource(): void
    {
        $this->expectNotToPerformAssertions();

        $this->listener('/oauth2/authorize?scope=mcp')->__invoke($this->event(null, null, [new Scope('mcp')]));
        $this->listener('/oauth2/authorize?scope=mcp&resource='.rawurlencode('https://other.example/api'))->__invoke($this->event(null, null));
    }

    public function testRejectsMissingChallengeWhenAnAppForwardsFromItsConsentPage(): void
    {
        $this->expectException(OAuthServerException::class);

        $this->listener('/oauth2/consent?scope=mcp&resource='.rawurlencode('https://mcp.example.test/_mcp'))->__invoke($this->event(null, null));
    }

    private function listener(string $uri): PkceListener
    {
        $settings = new McpOauthSettings(
            resourcePaths: ['/_mcp'],
            authorizationPrefix: '/oauth2',
            scopes: ['mcp'],
            loginRoute: 'app_login',
            redirectQueryParam: '_target_path',
            consent: 'page',
            cimdEnabled: true,
            trustedDomains: [],
            dcrEnabled: true,
            resourceIndicators: true,
            issuerIdentification: true,
            publicBaseUrl: 'https://mcp.example.test',
        );
        $canonical = new CanonicalResourceUri();
        $requestStack = new RequestStack();
        $requestStack->push(Request::create('https://mcp.example.test'.$uri));

        return new PkceListener(
            $requestStack,
            new McpRequestGuard($settings, new IssuerResolver($settings, $canonical), $canonical),
        );
    }

    /**
     * @param list<Scope> $scopes
     */
    private function event(?string $codeChallenge, ?string $codeChallengeMethod, array $scopes = []): AuthorizationRequestResolveEvent
    {
        $authorizationRequest = new AuthorizationRequest();
        if (null !== $codeChallenge && null !== $codeChallengeMethod) {
            $authorizationRequest->setCodeChallenge($codeChallenge);
            $authorizationRequest->setCodeChallengeMethod($codeChallengeMethod);
        }

        $client = $this->createStub(ClientInterface::class);
        $client->method('isConfidential')->willReturn(true);

        return new AuthorizationRequestResolveEvent(
            $authorizationRequest,
            $scopes,
            $client,
            $this->createStub(UserInterface::class),
        );
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use Recranet\McpOauthBundle\EventListener\AccessTokenAudienceListener;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\AccessTokenResourceClaims;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class AccessTokenAudienceListenerTest extends TestCase
{
    public function testKeepsExtraClaimsSetByOtherListeners(): void
    {
        $event = new AccessTokenExtraClaimsResolveEvent($this->createStub(ClientEntityInterface::class), []);
        $event->setExtraClaims(['team' => 42]);

        $this->listener(['resource' => 'https://mcp.example.test/_mcp'])($event);

        self::assertSame([
            'team' => 42,
            'resource' => 'https://mcp.example.test/_mcp',
        ], $event->getExtraClaims());
    }

    public function testLeavesExtraClaimsAloneForNonMcpTokens(): void
    {
        $event = new AccessTokenExtraClaimsResolveEvent($this->createStub(ClientEntityInterface::class), []);
        $event->setExtraClaims(['team' => 42]);

        $this->listener(['grant_type' => 'client_credentials'])($event);

        self::assertSame(['team' => 42], $event->getExtraClaims());
    }

    /**
     * @param array<string, string> $body
     */
    private function listener(array $body): AccessTokenAudienceListener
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
        $issuerResolver = new IssuerResolver($settings, $canonical);
        $stack = new RequestStack();
        $stack->push(Request::create('https://mcp.example.test/oauth2/token', 'POST', $body));

        return new AccessTokenAudienceListener(new AccessTokenResourceClaims(
            $settings,
            $stack,
            $issuerResolver,
            new McpRequestGuard($settings, $issuerResolver, $canonical),
        ));
    }
}

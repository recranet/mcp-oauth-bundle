<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use Lcobucci\JWT\Token\RegisteredClaims;
use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Recranet\McpOauthBundle\OAuth\AccessTokenResourceClaims;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * Injects RFC 8707 `resource` on MCP access tokens (`aud` is a registered JWT claim).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8707
 */
#[AsEventListener(event: OAuth2Events::ACCESS_TOKEN_EXTRA_CLAIMS_RESOLVE)]
final readonly class AccessTokenAudienceListener
{
    public function __construct(
        private AccessTokenResourceClaims $resourceClaims,
    ) {
    }

    public function __invoke(AccessTokenExtraClaimsResolveEvent $event): void
    {
        // League builds extra claims with Builder::withClaim(), which rejects
        // registered claims such as "aud". The resource binding is carried by
        // the "resource" claim, and ResourceAudienceValidator accepts either.
        $claims = array_diff_key(
            $this->resourceClaims->claims(),
            array_flip(RegisteredClaims::ALL),
        );

        if ([] === $claims) {
            return;
        }

        $event->setExtraClaims([...$event->getExtraClaims(), ...$claims]);
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use League\Bundle\OAuth2ServerBundle\Security\Authentication\Token\OAuth2Token;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

final class ScopeHeaderAuthenticator extends AbstractAuthenticator
{
    public const HEADER = 'X-Test-Scopes';

    public function supports(Request $request): bool
    {
        return $request->headers->has(self::HEADER);
    }

    public function authenticate(Request $request): Passport
    {
        $passport = new SelfValidatingPassport(new UserBadge('mcp-user', static fn (string $identifier): InMemoryUser => new InMemoryUser($identifier, null)));
        $passport->setAttribute('scopes', array_values(array_filter(explode(' ', (string) $request->headers->get(self::HEADER)))));

        return $passport;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        /** @var list<string> $scopes */
        $scopes = $passport->getAttribute('scopes');

        return new OAuth2Token($passport->getUser(), 'access-token', 'client', $scopes, 'ROLE_OAUTH2_');
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return new Response('', Response::HTTP_UNAUTHORIZED);
    }
}

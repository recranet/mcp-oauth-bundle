<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

/**
 * RFC 9207: add `iss` to an authorization-code redirect (query or fragment).
 *
 * League's authorize controller converts a PSR-7 302 into a generic Symfony
 * Response, so callers must apply this to the Location header rather than
 * waiting for a RedirectResponse.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9207
 */
final class AuthorizationResponseIssuer
{
    public function withIssuer(string $targetUrl, string $issuer): ?string
    {
        if (false === parse_url($targetUrl)) {
            return null;
        }

        $parts = explode('#', $targetUrl, 2);
        $beforeFragment = $parts[0];
        $fragment = $parts[1] ?? null;
        $queryStart = strpos($beforeFragment, '?');
        $query = false === $queryStart ? '' : substr($beforeFragment, $queryStart + 1);
        $parameter = 'iss='.rawurlencode($issuer);

        $params = $this->queryMap($query);
        if ($this->isAuthorizationResponse($params)) {
            if ($this->nonEmptyString($params, 'iss')) {
                return $targetUrl;
            }

            return self::append($beforeFragment, $parameter).(null === $fragment ? '' : '#'.$fragment);
        }

        $params = null !== $fragment && str_contains($fragment, '=') ? $this->queryMap($fragment) : [];
        if ($this->isAuthorizationResponse($params)) {
            if ($this->nonEmptyString($params, 'iss')) {
                return $targetUrl;
            }

            return $beforeFragment.'#'.self::append((string) $fragment, $parameter);
        }

        return null;
    }

    private static function append(string $parameters, string $parameter): string
    {
        return $parameters.(str_ends_with($parameters, '&') ? '' : '&').$parameter;
    }

    /**
     * @param array<mixed> $params
     */
    private function isAuthorizationResponse(array $params): bool
    {
        return $this->nonEmptyString($params, 'code') || $this->nonEmptyString($params, 'error');
    }

    /**
     * @param array<mixed> $params
     */
    private function nonEmptyString(array $params, string $key): bool
    {
        return isset($params[$key]) && \is_string($params[$key]) && '' !== $params[$key];
    }

    /**
     * @return array<mixed>
     */
    private function queryMap(string $query): array
    {
        $params = [];
        parse_str($query, $params);

        return $params;
    }
}

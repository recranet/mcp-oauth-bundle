<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\Request;

/**
 * Resolves OAuth issuer, MCP resource URI, and well-known metadata URLs.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8414
 * @see https://datatracker.ietf.org/doc/html/rfc9728
 */
final readonly class IssuerResolver
{
    public function __construct(
        private McpOauthSettings $settings,
        private CanonicalResourceUri $canonicalResourceUri,
    ) {
    }

    public function issuer(Request $request): string
    {
        if (null !== $this->settings->publicBaseUrl && '' !== $this->settings->publicBaseUrl) {
            return rtrim($this->settings->publicBaseUrl, '/');
        }

        return $request->getSchemeAndHttpHost();
    }

    public function resource(Request $request): string
    {
        return $this->canonicalResourceUri->combine($this->issuer($request), $this->resourcePath($request));
    }

    /**
     * @return list<string>
     */
    public function resources(Request $request): array
    {
        $issuer = $this->issuer($request);

        return array_values(array_map(
            fn (string $path): string => $this->canonicalResourceUri->combine($issuer, $path),
            $this->settings->resourcePaths,
        ));
    }

    public function resourcePath(Request $request): string
    {
        $fromRequest = $this->matchResourcePath($request->getPathInfo());
        if (null !== $fromRequest) {
            return $fromRequest;
        }

        $wellKnown = $request->attributes->get('path');
        if (\is_string($wellKnown) && '' !== $wellKnown) {
            $fromWellKnown = $this->matchResourcePath('/'.ltrim($wellKnown, '/'));
            if (null !== $fromWellKnown) {
                return $fromWellKnown;
            }
        }

        return $this->settings->resourcePaths[0];
    }

    public function authorizationServerMetadataUrl(Request $request): string
    {
        return $this->issuer($request).'/.well-known/oauth-authorization-server';
    }

    public function protectedResourceMetadataUrl(Request $request): string
    {
        $suffix = trim($this->resourcePath($request), '/');
        $url = $this->issuer($request).'/.well-known/oauth-protected-resource';
        if ('' !== $suffix) {
            $url .= '/'.$suffix;
        }

        return $url;
    }

    public function authorizeUrl(Request $request): string
    {
        return $this->issuer($request).rtrim($this->settings->authorizationPrefix, '/').'/authorize';
    }

    public function tokenUrl(Request $request): string
    {
        return $this->issuer($request).rtrim($this->settings->authorizationPrefix, '/').'/token';
    }

    public function registrationUrl(Request $request): string
    {
        return $this->issuer($request).rtrim($this->settings->authorizationPrefix, '/').'/register';
    }

    private function matchResourcePath(string $pathInfo): ?string
    {
        $normalized = rtrim($pathInfo, '/');
        $normalized = '' === $normalized ? '/' : $normalized;

        foreach ($this->settings->resourcePaths as $path) {
            $expected = rtrim($path, '/');
            $expected = '' === $expected ? '/' : $expected;
            if ($normalized === $expected) {
                return $path;
            }
        }

        return null;
    }
}

<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpFoundation\Request;

/**
 * Listeners call this before touching a request: MCP HTTP path, or
 * authorize/token that actually targets MCP. Anything else is left alone.
 *
 * @see https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
 */
final readonly class McpRequestGuard
{
    public const AUTHORIZE_CONTROLLER = 'league.oauth2_server.controller.authorization::indexAction';
    public const TOKEN_CONTROLLER = 'league.oauth2_server.controller.token::indexAction';

    public function __construct(
        private McpOauthSettings $settings,
        private IssuerResolver $issuerResolver,
        private CanonicalResourceUri $canonicalResourceUri,
    ) {
    }

    public function isResourcePath(Request $request): bool
    {
        foreach ($this->settings->resourcePaths as $path) {
            if ($this->pathEquals($request->getPathInfo(), $path)) {
                return true;
            }
        }

        return false;
    }

    public function isAuthorizeRequest(Request $request): bool
    {
        return self::AUTHORIZE_CONTROLLER === $this->controller($request);
    }

    public function isTokenRequest(Request $request): bool
    {
        return self::TOKEN_CONTROLLER === $this->controller($request);
    }

    public function isMcpAuthorize(Request $request): bool
    {
        return $this->isAuthorizeRequest($request) && $this->targetsMcp($request);
    }

    public function isMcpToken(Request $request): bool
    {
        return $this->isTokenRequest($request) && $this->targetsMcp($request);
    }

    public function targetsMcp(Request $request): bool
    {
        return null !== $this->mcpResource($request);
    }

    public function mcpResource(Request $request): ?string
    {
        $resource = $this->resourceParameter($request);
        if (null === $resource) {
            return null;
        }

        foreach ($this->issuerResolver->resources($request) as $expected) {
            if ($this->canonicalResourceUri->matches($expected, $resource)) {
                return $resource;
            }
        }

        return null;
    }

    private function controller(Request $request): ?string
    {
        $controller = $request->attributes->get('_controller');
        if (\is_array($controller) && \is_string($controller[0] ?? null) && \is_string($controller[1] ?? null)) {
            return $controller[0].'::'.$controller[1];
        }

        return \is_string($controller) ? $controller : null;
    }

    private function pathEquals(string $pathInfo, string $expected): bool
    {
        return $this->normalizePath($pathInfo) === $this->normalizePath($expected);
    }

    private function normalizePath(string $path): string
    {
        $normalized = rtrim($path, '/');

        return '' === $normalized ? '/' : $normalized;
    }

    private function resourceParameter(Request $request): ?string
    {
        $value = $request->query->get('resource') ?? $request->request->get('resource');

        return \is_string($value) && '' !== $value ? $value : null;
    }
}

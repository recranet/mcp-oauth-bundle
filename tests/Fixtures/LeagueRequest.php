<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Symfony\Component\HttpFoundation\Request;

final class LeagueRequest
{
    /**
     * @param array<string, mixed> $parameters
     */
    public static function authorize(string $uri, string $method = 'GET', array $parameters = []): Request
    {
        $request = Request::create($uri, $method, $parameters);
        $request->attributes->set('_controller', ['league.oauth2_server.controller.authorization', 'indexAction']);

        return $request;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    public static function token(string $uri, string $method = 'POST', array $parameters = []): Request
    {
        $request = Request::create($uri, $method, $parameters);
        $request->attributes->set('_controller', McpRequestGuard::TOKEN_CONTROLLER);

        return $request;
    }
}

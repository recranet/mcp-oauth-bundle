<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class LeagueEndpointController
{
    public function indexAction(Request $request): Response
    {
        $redirectUri = $request->query->get('redirect_uri');
        if (\is_string($redirectUri)) {
            return new Response('', Response::HTTP_FOUND, ['Location' => $redirectUri.'?code=abc']);
        }

        return new Response('league');
    }
}

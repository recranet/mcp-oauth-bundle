<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Consent;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

interface ConsentEntryPointInterface
{
    public function start(Request $request, ConsentRequest $consent): Response;
}

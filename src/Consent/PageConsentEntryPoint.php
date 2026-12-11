<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Consent;

use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class PageConsentEntryPoint implements ConsentEntryPointInterface
{
    public function __construct(
        private UrlGeneratorInterface $urlGenerator,
    ) {
    }

    public function start(Request $request, ConsentRequest $consent): Response
    {
        return new RedirectResponse($this->urlGenerator->generate('mcp_oauth_consent', ['consent_id' => $consent->id]));
    }
}

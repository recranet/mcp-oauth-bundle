<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Controller;

use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Twig\Environment;

final readonly class ConsentController
{
    public function __construct(
        private Environment $twig,
        private ?CsrfTokenManagerInterface $csrfTokenManager,
        private ConsentDecisions $consentDecisions,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        $consentId = (string) $request->query->get('consent_id', '');
        $consent = $this->consentDecisions->find($consentId);
        if (null === $consent) {
            return $this->secure(new Response('Unknown or expired consent request.', Response::HTTP_BAD_REQUEST));
        }

        $csrfTokenManager = $this->csrfTokenManager ?? throw new \LogicException('The MCP OAuth consent page requires CSRF protection. Enable "framework.csrf_protection", or set "mcp_oauth.consent.entry_point" to your own consent page.');

        if ($request->isMethod('POST')) {
            $token = (string) $request->request->get('_csrf_token', '');
            if (!$csrfTokenManager->isTokenValid(new CsrfToken('mcp_oauth_consent', $token))) {
                return $this->secure(new Response('Invalid CSRF token.', Response::HTTP_FORBIDDEN));
            }

            $consent = match ($request->request->get('decision')) {
                'approve' => $this->consentDecisions->approve($consentId),
                'deny' => $this->consentDecisions->deny($consentId),
                default => null,
            };
            if (null === $consent) {
                return $this->secure(new Response('Unknown consent decision.', Response::HTTP_BAD_REQUEST));
            }

            return $this->secure(new Response('', Response::HTTP_FOUND, ['Location' => $consent->authorizeUrl]));
        }

        $html = $this->twig->render('@McpOauth/consent.html.twig', [
            'client_name' => $consent->clientName,
            'redirect_host' => (string) parse_url($consent->redirectUri, \PHP_URL_HOST),
            'csrf_token' => $csrfTokenManager->getToken('mcp_oauth_consent')->getValue(),
        ]);

        return $this->secure(new Response($html));
    }

    private function secure(Response $response): Response
    {
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "frame-ancestors 'none'");
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}

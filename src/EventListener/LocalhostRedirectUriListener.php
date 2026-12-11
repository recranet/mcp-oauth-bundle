<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class LocalhostRedirectUriListener
{
    private const SESSION_KEY = 'mcp_oauth.localhost_redirect_uris';
    private const MAX_PENDING = 5;

    public function __construct(
        private McpRequestGuard $mcpRequestGuard,
    ) {
    }

    #[AsEventListener(event: KernelEvents::CONTROLLER, priority: -8)]
    public function removePort(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        $listedUris = $request->attributes->get('mcp_oauth.redirect_uris');
        if (!\is_array($listedUris)) {
            return;
        }

        $authorize = $this->mcpRequestGuard->isAuthorizeRequest($request);
        $parameters = $authorize ? $request->query : $request->request;
        $redirectUri = $parameters->get('redirect_uri');
        if (!\is_string($redirectUri)) {
            return;
        }

        $listedUri = self::withoutPort($redirectUri);
        if (null === $listedUri || !\in_array($listedUri, $listedUris, true)) {
            return;
        }

        if ($authorize && !self::remember($request, $redirectUri)) {
            return;
        }

        $parameters->set('redirect_uri', $listedUri);
    }

    #[AsEventListener(event: KernelEvents::RESPONSE)]
    public function restorePort(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        $response = $event->getResponse();
        $location = $response->headers->get('Location');
        if (null === $location || !$response->isRedirection() || 1 !== preg_match('#^http://localhost[/?]#', $location)) {
            return;
        }

        $key = self::key($request);
        if (null === $key || !$request->hasSession() || !$this->mcpRequestGuard->isMcpAuthorize($request)) {
            return;
        }

        $session = $request->getSession();
        $pending = self::pending($session);
        $redirectUri = $pending[$key] ?? null;
        if (!\is_string($redirectUri)) {
            return;
        }

        $listedUri = self::withoutPort($redirectUri);
        if (null === $listedUri || !str_starts_with($location, $listedUri) || !\in_array($location[\strlen($listedUri)] ?? '', ['?', '&'], true)) {
            return;
        }

        $location = $redirectUri.substr($location, \strlen($listedUri));
        if ($response instanceof RedirectResponse) {
            $response->setTargetUrl($location);
        }
        $response->headers->set('Location', $location);

        unset($pending[$key]);
        $session->set(self::SESSION_KEY, $pending);
    }

    private static function withoutPort(string $redirectUri): ?string
    {
        if (1 !== preg_match('#^http://localhost:[0-9]{1,5}(?=[/?]|\z)#', $redirectUri, $matches)) {
            return null;
        }

        return 'http://localhost'.substr($redirectUri, \strlen($matches[0]));
    }

    private static function remember(Request $request, string $redirectUri): bool
    {
        $key = self::key($request);
        if (null === $key || !$request->hasSession()) {
            return false;
        }

        $session = $request->getSession();
        $pending = self::pending($session);
        unset($pending[$key]);
        $pending[$key] = $redirectUri;
        $session->set(self::SESSION_KEY, \array_slice($pending, -self::MAX_PENDING, null, true));

        return true;
    }

    private static function key(Request $request): ?string
    {
        $query = $request->query->all();
        $clientId = $query['client_id'] ?? null;
        $codeChallenge = $query['code_challenge'] ?? null;

        return \is_string($clientId) && \is_string($codeChallenge) ? hash('sha256', $clientId.' '.$codeChallenge) : null;
    }

    /**
     * @return array<string, mixed>
     */
    private static function pending(SessionInterface $session): array
    {
        $pending = $session->get(self::SESSION_KEY, []);

        return \is_array($pending) ? $pending : [];
    }
}

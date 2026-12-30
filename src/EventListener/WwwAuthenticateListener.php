<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use Recranet\McpOauthBundle\OAuth\ChallengeScopeProviderInterface;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\OAuth\WwwAuthenticateHeader;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

#[AsEventListener(event: KernelEvents::RESPONSE, priority: 0)]
final readonly class WwwAuthenticateListener
{
    private const DENIAL_ATTRIBUTE = '_mcp_oauth_denial';

    public function __construct(
        private ChallengeScopeProviderInterface $challengeScopeProvider,
        private IssuerResolver $issuerResolver,
        private WwwAuthenticateHeader $wwwAuthenticateHeader,
        private McpRequestGuard $mcpRequestGuard,
    ) {
    }

    public function __invoke(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        if (!$this->mcpRequestGuard->isResourcePath($request)) {
            return;
        }

        $response = $event->getResponse();
        $status = $response->getStatusCode();
        if (Response::HTTP_UNAUTHORIZED !== $status && Response::HTTP_FORBIDDEN !== $status) {
            return;
        }

        $response->headers->set('Access-Control-Expose-Headers', 'WWW-Authenticate');
        $response->headers->remove('Mcp-Session-Id');
        if (self::hasResourceMetadata($response)) {
            return;
        }

        $denial = null;
        $error = null;
        if (Response::HTTP_FORBIDDEN === $status) {
            $denial = $request->attributes->get(self::DENIAL_ATTRIBUTE);
            $error = 'insufficient_scope';
        } elseif (str_starts_with($request->headers->get('Authorization', ''), 'Bearer ')) {
            $error = 'invalid_token';
        }
        $header = $this->wwwAuthenticateHeader->format(
            $this->issuerResolver->protectedResourceMetadataUrl($request),
            $this->challengeScopeProvider->scopes($request, $denial),
            $error,
        );
        $response->headers->set('WWW-Authenticate', $header);
    }

    /**
     * Keeps the denied access check for the challenge. Runs before the firewall's exception listener, which stops the
     * event when it sets a response.
     */
    #[AsEventListener(event: KernelEvents::EXCEPTION, priority: 128)]
    public function keepDenial(ExceptionEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$this->mcpRequestGuard->isResourcePath($request)) {
            return;
        }

        $exception = $event->getThrowable();
        while (null !== $exception && !$exception instanceof AccessDeniedException) {
            $exception = $exception->getPrevious();
        }

        $request->attributes->set(self::DENIAL_ATTRIBUTE, $exception);
    }

    private static function hasResourceMetadata(Response $response): bool
    {
        foreach ($response->headers->all('WWW-Authenticate') as $challenge) {
            if (1 === preg_match('/(?:^|[\s,])resource_metadata\s*=/i', (string) $challenge)) {
                return true;
            }
        }

        return false;
    }
}

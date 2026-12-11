<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use League\Bundle\OAuth2ServerBundle\Security\Authentication\Token\OAuth2Token;
use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use Recranet\McpOauthBundle\OAuth\IssuerResolver;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Recranet\McpOauthBundle\OAuth\WwwAuthenticateHeader;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

#[AsEventListener(event: KernelEvents::REQUEST, priority: 7)]
final readonly class ScopePolicyListener
{
    public function __construct(
        private ScopePolicy $scopePolicy,
        private TokenStorageInterface $tokenStorage,
        private McpRequestGuard $mcpRequestGuard,
        private IssuerResolver $issuerResolver,
        private WwwAuthenticateHeader $wwwAuthenticateHeader,
    ) {
    }

    public function __invoke(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        if (!$this->mcpRequestGuard->isResourcePath($request)) {
            return;
        }

        $token = $this->tokenStorage->getToken();
        if (!$token instanceof OAuth2Token) {
            return;
        }

        $payload = $request->isMethod('POST') && $this->scopePolicy->inspectsBody() ? json_decode($request->getContent(), true) : null;
        $required = $this->scopePolicy->requiredFor($payload);
        if ([] === array_diff($required, $this->scopePolicy->expand($token->getScopes()))) {
            return;
        }

        $event->setResponse(new Response('', Response::HTTP_FORBIDDEN, [
            'WWW-Authenticate' => $this->wwwAuthenticateHeader->format(
                $this->issuerResolver->protectedResourceMetadataUrl($request),
                $required,
                'insufficient_scope',
            ),
        ]));
    }
}

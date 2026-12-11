<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Recranet\McpOauthBundle\Consent\ConsentEntryPointInterface;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\RequestStack;

#[AsEventListener(event: OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE)]
final readonly class ConsentListener
{
    public function __construct(
        private RequestStack $requestStack,
        private McpRequestGuard $mcpRequestGuard,
        private ConsentDecisions $consentDecisions,
        private ConsentEntryPointInterface $entryPoint,
        private bool $autoApprove,
    ) {
    }

    public function __invoke(AuthorizationRequestResolveEvent $event): void
    {
        $request = $this->requestStack->getCurrentRequest();
        if (null === $request || !$this->mcpRequestGuard->targetsMcp($request)) {
            return;
        }

        if ($this->autoApprove) {
            $event->resolveAuthorization(AuthorizationRequestResolveEvent::AUTHORIZATION_APPROVED);

            return;
        }

        if (!$request->hasSession()) {
            return;
        }

        $decision = $this->consentDecisions->takeDecision($request);
        if (null !== $decision) {
            $event->resolveAuthorization($decision);

            return;
        }

        $event->setResponse($this->entryPoint->start($request, $this->consentDecisions->open($request, $event)));
    }
}

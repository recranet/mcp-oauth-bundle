<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Consent;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use Recranet\McpOauthBundle\EventListener\CimdRequestListener;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class ConsentDecisions
{
    public const PENDING_SESSION_KEY = 'mcp_oauth.pending_consents';
    public const DECISION_SESSION_KEY = 'mcp_oauth.consent_decision';

    private const MAX_PENDING = 5;

    public function __construct(
        private RequestStack $requestStack,
        private UrlGeneratorInterface $urlGenerator,
    ) {
    }

    public function find(string $consentId): ?ConsentRequest
    {
        $consent = $this->pending($this->requestStack->getSession())[$consentId] ?? null;
        if (!\is_array($consent) || !isset($consent['query'], $consent['client_id'], $consent['client_name'], $consent['scopes'], $consent['redirect_uri'])) {
            return null;
        }

        return $this->consentRequest($consentId, $consent);
    }

    public function approve(string $consentId): ConsentRequest
    {
        return $this->decide($consentId, true);
    }

    public function deny(string $consentId): ConsentRequest
    {
        return $this->decide($consentId, false);
    }

    public function open(Request $request, AuthorizationRequestResolveEvent $event): ConsentRequest
    {
        $session = $request->getSession();
        $client = $event->getClient();
        $pending = $this->pending($session);
        $consentId = bin2hex(random_bytes(16));
        $consent = [
            'query' => self::normalize(self::originalQuery($request)),
            'client_id' => $client->getIdentifier(),
            'client_name' => $client->getName(),
            'scopes' => array_map(strval(...), $event->getScopes()),
            'redirect_uri' => $event->getRedirectUri() ?? (string) ($client->getRedirectUris()[0] ?? ''),
        ];
        $pending[$consentId] = $consent;
        $session->set(self::PENDING_SESSION_KEY, \array_slice($pending, -self::MAX_PENDING, null, true));

        return $this->consentRequest($consentId, $consent);
    }

    public function takeDecision(Request $request): ?bool
    {
        $decision = $request->getSession()->remove(self::DECISION_SESSION_KEY);
        if (!\is_array($decision) || $decision['query'] !== self::normalize(self::originalQuery($request))) {
            return null;
        }

        return true === $decision['approved'];
    }

    private function decide(string $consentId, bool $approved): ConsentRequest
    {
        $consent = $this->find($consentId) ?? throw new \InvalidArgumentException(\sprintf('There is no pending consent request "%s".', $consentId));
        $session = $this->requestStack->getSession();
        $pending = $this->pending($session);
        $session->set(self::DECISION_SESSION_KEY, ['query' => $pending[$consentId]['query'], 'approved' => $approved]);
        unset($pending[$consentId]);
        $session->set(self::PENDING_SESSION_KEY, $pending);

        return $consent;
    }

    /**
     * @param array<string, mixed> $consent
     */
    private function consentRequest(string $consentId, array $consent): ConsentRequest
    {
        return new ConsentRequest(
            $consentId,
            $consent['client_id'],
            $consent['client_name'],
            $consent['scopes'],
            $consent['redirect_uri'],
            $this->urlGenerator->generate('oauth2_authorize', $consent['query']),
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function pending(SessionInterface $session): array
    {
        $pending = $session->get(self::PENDING_SESSION_KEY, []);

        return \is_array($pending) ? $pending : [];
    }

    /**
     * @return array<mixed>
     */
    private static function originalQuery(Request $request): array
    {
        $query = $request->attributes->get(CimdRequestListener::ORIGINAL_QUERY_ATTRIBUTE);

        return \is_array($query) ? $query : $request->query->all();
    }

    /**
     * @param array<mixed> $values
     *
     * @return array<mixed>
     */
    private static function normalize(array $values): array
    {
        ksort($values);

        return array_map(static fn (mixed $value): mixed => \is_array($value) ? self::normalize($value) : $value, $values);
    }
}

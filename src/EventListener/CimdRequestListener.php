<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use Recranet\McpOauthBundle\Cimd\CimdException;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataResolver;
use Recranet\McpOauthBundle\McpOauthSettings;
use Recranet\McpOauthBundle\OAuth\LeagueClientSynchronizer;
use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * CIMD: rewrite an HTTPS URL `client_id` before League sees it (identifier column is VARCHAR(32)).
 *
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00
 */
#[AsEventListener(event: KernelEvents::CONTROLLER)]
final readonly class CimdRequestListener
{
    public const ORIGINAL_QUERY_ATTRIBUTE = 'mcp_oauth.original_query';

    public function __construct(
        private McpOauthSettings $settings,
        private ClientIdMetadataResolver $resolver,
        private McpRequestGuard $mcpRequestGuard,
        private Security $security,
        private ?LeagueClientSynchronizer $clientSynchronizer = null,
    ) {
    }

    public function __invoke(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        $clientId = $this->cimdClientId($request);
        if (null === $clientId) {
            return;
        }

        $authorize = $this->mcpRequestGuard->isMcpAuthorize($request);
        if ($authorize && null === $this->security->getUser()) {
            throw new AccessDeniedException('Log in before authorizing an MCP client.');
        }

        if (!$authorize && true !== $this->clientSynchronizer?->hasCimdClient($clientId)) {
            self::rejectClient($event, 'Unknown client, authorize it first.');

            return;
        }

        try {
            $document = $this->resolver->resolve($clientId);
            if ($authorize) {
                $this->clientSynchronizer?->persistFromCimd($clientId, $document);
            }
        } catch (CimdException $e) {
            self::rejectClient($event, $e->getMessage());

            return;
        }

        $request->attributes->set(self::ORIGINAL_QUERY_ATTRIBUTE, $request->query->all());
        $request->attributes->set('mcp_oauth.original_client_id', $clientId);
        $request->attributes->set('mcp_oauth.client_name', $document->clientName);
        $request->attributes->set('mcp_oauth.redirect_uris', $document->redirectUris);
        $identifier = LeagueClientSynchronizer::hashClientId($clientId);
        $request->query->set('client_id', $identifier);
        $request->request->set('client_id', $identifier);
    }

    private static function rejectClient(ControllerEvent $event, string $description): void
    {
        $response = new JsonResponse(['error' => 'invalid_client', 'error_description' => $description], 400);
        $event->setController(static fn (): JsonResponse => $response);
    }

    private function cimdClientId(Request $request): ?string
    {
        if (!$this->settings->cimdEnabled || (!$this->mcpRequestGuard->isMcpAuthorize($request) && !$this->mcpRequestGuard->isMcpToken($request))) {
            return null;
        }

        $value = $request->query->get('client_id') ?? $request->request->get('client_id');

        return \is_string($value) && str_starts_with($value, 'https://') ? $value : null;
    }
}

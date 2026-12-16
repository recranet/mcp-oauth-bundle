<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\OAuth;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\Bundle\OAuth2ServerBundle\OAuth2Grants;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataDocument;
use Recranet\McpOauthBundle\Event\CimdClientAuthorizeEvent;
use Recranet\McpOauthBundle\Event\CimdClientSaveEvent;
use Recranet\McpOauthBundle\McpOauthSettings;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final readonly class LeagueClientSynchronizer
{
    /**
     * @param class-string<AbstractClient> $clientClass
     */
    public function __construct(
        private McpOauthSettings $settings,
        private EventDispatcherInterface $eventDispatcher,
        private PasswordHasherInterface $passwordHasher,
        private ?ClientManagerInterface $clientManager = null,
        private string $clientClass = Client::class,
    ) {
    }

    /**
     * Doctrine `oauth2_client.identifier` is VARCHAR(32). A CIMD URL is not.
     *
     * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00
     *
     * @return non-empty-string
     */
    public static function hashClientId(string $clientIdUrl): string
    {
        return substr(hash('sha256', $clientIdUrl), 0, 32);
    }

    public function hasCimdClient(string $clientIdUrl): bool
    {
        return null !== $this->clientManager?->find(self::hashClientId($clientIdUrl));
    }

    public function persistFromCimd(string $clientIdUrl, ClientIdMetadataDocument $document): string
    {
        $identifier = self::hashClientId($clientIdUrl);
        if (null === $this->clientManager) {
            return $identifier;
        }

        $client = $this->clientManager->find($identifier);
        if (null !== $client) {
            if (!$client instanceof AbstractClient) {
                throw new \LogicException(\sprintf('The stored client "%s" must extend "%s".', $identifier, AbstractClient::class));
            }
            if ($this->updateFromCimd($client, $document)) {
                $this->eventDispatcher->dispatch(new CimdClientSaveEvent($client, $clientIdUrl, $document, false));
                $this->clientManager->save($client);
            }

            $this->eventDispatcher->dispatch(new CimdClientAuthorizeEvent($identifier, $clientIdUrl, $document));

            return $identifier;
        }

        $client = new $this->clientClass($document->clientName, $identifier, null);
        $this->configurePublicClient($client, $document->redirectUris);
        $this->eventDispatcher->dispatch(new CimdClientSaveEvent($client, $clientIdUrl, $document, true));
        try {
            $this->clientManager->save($client);
        } catch (\Throwable $e) {
            if (!$this->storedByAnotherRequest($identifier)) {
                throw $e;
            }

            throw new ServiceUnavailableHttpException(1, 'The client was stored by a concurrent request. Try again.', $e);
        }

        $this->eventDispatcher->dispatch(new CimdClientAuthorizeEvent($identifier, $clientIdUrl, $document));

        return $identifier;
    }

    private function storedByAnotherRequest(string $identifier): bool
    {
        try {
            return null !== $this->clientManager?->find($identifier);
        } catch (\Throwable) {
            return false;
        }
    }

    private function updateFromCimd(ClientInterface $client, ClientIdMetadataDocument $document): bool
    {
        $redirectUris = array_map(static fn (RedirectUri $uri): string => (string) $uri, $client->getRedirectUris());
        $renamed = method_exists($client, 'setName') && $client->getName() !== $document->clientName;
        if (!$renamed && $redirectUris === $document->redirectUris) {
            return false;
        }

        if ($renamed) {
            $client->setName($document->clientName);
        }
        $client->setRedirectUris(...array_map(
            static fn (string $uri): RedirectUri => new RedirectUri($uri),
            $document->redirectUris,
        ));

        return true;
    }

    /**
     * @param list<string> $redirectUris
     * @param list<string> $grantTypes
     * @param list<string> $scopes
     *
     * @return array{client_id: non-empty-string, client_secret: non-empty-string|null}
     */
    public function persistFromDcr(
        string $name,
        array $redirectUris,
        string $tokenEndpointAuthMethod,
        array $grantTypes,
        array $scopes,
    ): array {
        if (null === $this->clientManager) {
            throw new \LogicException('Dynamic client registration requires league/oauth2-server-bundle client persistence.');
        }

        $identifier = bin2hex(random_bytes(16));
        $plainSecret = 'none' === $tokenEndpointAuthMethod ? null : bin2hex(random_bytes(32));
        $storedSecret = null === $plainSecret ? null : $this->passwordHasher->hash($plainSecret);

        $client = new $this->clientClass($name, $identifier, $storedSecret);
        $this->configureClient($client, $redirectUris, $grantTypes, $scopes);
        $this->clientManager->save($client);

        return [
            'client_id' => $identifier,
            'client_secret' => $plainSecret,
        ];
    }

    /**
     * @param list<string> $redirectUris
     */
    private function configurePublicClient(AbstractClient $client, array $redirectUris): void
    {
        $this->configureClient(
            $client,
            $redirectUris,
            [OAuth2Grants::AUTHORIZATION_CODE, OAuth2Grants::REFRESH_TOKEN],
            $this->settings->scopes,
        );
    }

    /**
     * @param list<string> $redirectUris
     * @param list<string> $grantTypes
     * @param list<string> $scopes
     */
    private function configureClient(AbstractClient $client, array $redirectUris, array $grantTypes, array $scopes): void
    {
        $client->setActive(true);
        $client->setAllowPlainTextPkce(false);
        if ([] !== $redirectUris) {
            $client->setRedirectUris(...array_map(
                static fn (string $uri): RedirectUri => new RedirectUri($uri),
                $redirectUris,
            ));
        }
        $client->setGrants(...array_map(
            static fn (string $grantType): Grant => new Grant($grantType),
            $grantTypes,
        ));
        $client->setScopes(...array_map(
            static fn (string $scope): Scope => new Scope($scope),
            $scopes,
        ));
    }
}

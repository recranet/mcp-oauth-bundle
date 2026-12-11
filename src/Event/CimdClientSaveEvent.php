<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Event;

use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;
use Recranet\McpOauthBundle\Cimd\ClientIdMetadataDocument;
use Symfony\Contracts\EventDispatcher\Event;

final class CimdClientSaveEvent extends Event
{
    public function __construct(
        private readonly AbstractClient $client,
        private readonly string $clientIdUrl,
        private readonly ClientIdMetadataDocument $document,
        private readonly bool $new,
    ) {
    }

    public function getClient(): AbstractClient
    {
        return $this->client;
    }

    public function getClientIdUrl(): string
    {
        return $this->clientIdUrl;
    }

    public function getDocument(): ClientIdMetadataDocument
    {
        return $this->document;
    }

    public function isNew(): bool
    {
        return $this->new;
    }
}

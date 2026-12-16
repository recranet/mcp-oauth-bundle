<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Event;

use Recranet\McpOauthBundle\Cimd\ClientIdMetadataDocument;
use Symfony\Contracts\EventDispatcher\Event;

final class CimdClientAuthorizeEvent extends Event
{
    /**
     * @param non-empty-string $clientIdentifier
     */
    public function __construct(
        private readonly string $clientIdentifier,
        private readonly string $clientIdUrl,
        private readonly ClientIdMetadataDocument $document,
    ) {
    }

    /**
     * @return non-empty-string
     */
    public function getClientIdentifier(): string
    {
        return $this->clientIdentifier;
    }

    public function getClientIdUrl(): string
    {
        return $this->clientIdUrl;
    }

    public function getDocument(): ClientIdMetadataDocument
    {
        return $this->document;
    }
}

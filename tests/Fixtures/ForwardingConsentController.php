<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Fixtures;

use Recranet\McpOauthBundle\OAuth\McpRequestGuard;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final readonly class ForwardingConsentController
{
    public function __construct(
        private HttpKernelInterface $httpKernel,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        $subRequest = $request->duplicate(null, null, ['_controller' => McpRequestGuard::AUTHORIZE_CONTROLLER]);

        return $this->httpKernel->handle($subRequest, HttpKernelInterface::SUB_REQUEST);
    }
}

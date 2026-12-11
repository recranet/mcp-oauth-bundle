<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\OAuth;

use Recranet\McpOauthBundle\OAuth\ResourceAudienceValidator;
use Recranet\McpOauthBundle\OAuth\CanonicalResourceUri;
use PHPUnit\Framework\TestCase;

final class ResourceAudienceValidatorTest extends TestCase
{
    public function testAcceptsResourceOrAudClaim(): void
    {
        $validator = new ResourceAudienceValidator(new CanonicalResourceUri());
        $resource = 'https://mcp.example.test/_mcp';

        self::assertTrue($validator->tokenTargetsResource(['resource' => $resource], $resource));
        self::assertTrue($validator->tokenTargetsResource(['aud' => $resource], $resource));
        self::assertTrue($validator->tokenTargetsResource(['aud' => ['other', $resource]], $resource));
        self::assertFalse($validator->tokenTargetsResource(['aud' => 'some-client'], $resource));
    }
}

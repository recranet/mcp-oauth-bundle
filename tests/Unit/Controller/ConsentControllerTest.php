<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\Tests\Unit\Controller;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use PHPUnit\Framework\TestCase;
use Recranet\McpOauthBundle\Consent\ConsentDecisions;
use Recranet\McpOauthBundle\Controller\ConsentController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Twig\Environment;
use Twig\Loader\ArrayLoader;

final class ConsentControllerTest extends TestCase
{
    private Request $request;
    private ConsentDecisions $consentDecisions;

    protected function setUp(): void
    {
        $this->request = Request::create('https://mcp.example.test/oauth2/authorize?scope=mcp&client_id=legit&response_type=code');
        $this->request->setSession(new Session(new MockArraySessionStorage()));
        $requestStack = new RequestStack();
        $requestStack->push($this->request);
        $this->consentDecisions = new ConsentDecisions($requestStack, self::createStub(UrlGeneratorInterface::class));
    }

    public function testAnswersAnUnknownConsentRequestWithoutCsrfProtection(): void
    {
        $response = $this->controller()($this->consentRequest('unknown'));

        self::assertSame(400, $response->getStatusCode());
    }

    public function testRequiresCsrfProtectionToShowAPendingConsentRequest(): void
    {
        $event = new AuthorizationRequestResolveEvent(new AuthorizationRequest(), [], new Client('Claude', 'legit', null), new InMemoryUser('user', null));
        $consentId = $this->consentDecisions->open($this->request, $event)->id;

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('framework.csrf_protection');

        $this->controller()($this->consentRequest($consentId));
    }

    private function controller(): ConsentController
    {
        return new ConsentController(new Environment(new ArrayLoader()), null, $this->consentDecisions);
    }

    private function consentRequest(string $consentId): Request
    {
        $request = Request::create('https://mcp.example.test/oauth2/consent?consent_id='.$consentId);
        $request->setSession($this->request->getSession());

        return $request;
    }
}

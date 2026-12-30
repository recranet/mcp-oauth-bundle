<?php

declare(strict_types=1);

namespace Recranet\McpOauthBundle\EventListener;

use Symfony\AI\AiBundle\Security\Attribute\IsGrantedTool;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * Checks #[IsGrantedTool] on the tools that an MCP request calls, before the MCP server runs. A denial reaches the
 * firewall with every denied attribute, so the client gets a 403 with one WWW-Authenticate challenge for all of them.
 */
#[AsEventListener(event: KernelEvents::CONTROLLER)]
final readonly class IsGrantedToolListener
{
    /**
     * @param array<string, array<string, array{class-string, string}>> $tools handler per tool name, per controller
     */
    public function __construct(
        private AuthorizationCheckerInterface $authorizationChecker,
        private array $tools,
    ) {
    }

    public function __invoke(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        $controller = $request->attributes->get('_controller');
        if (!\is_string($controller) || !isset($this->tools[$controller])) {
            return;
        }

        $tools = $this->tools[$controller];
        $denials = [];
        foreach ($this->calledTools($request->getContent()) as $name) {
            if (!isset($tools[$name])) {
                continue;
            }

            [$class, $method] = $tools[$name];
            foreach (self::attributes($class, $method) as $attribute) {
                $key = (string) $attribute->attribute;
                if (isset($denials[$key])) {
                    continue;
                }

                $denial = $this->denial($attribute);
                if (null !== $denial) {
                    $denials[$key] = $denial;
                }
            }
        }

        if ([] === $denials) {
            return;
        }

        $deniedAttributes = [];
        foreach ($denials as $denial) {
            $deniedAttributes = array_merge($deniedAttributes, $denial->getAttributes());
        }

        $exception = reset($denials);
        $exception->setAttributes($deniedAttributes);

        throw $exception;
    }

    /**
     * @param class-string $class
     *
     * @return list<IsGrantedTool>
     */
    public static function attributes(string $class, string $method): array
    {
        $classAttributes = (new \ReflectionClass($class))->getAttributes(IsGrantedTool::class);
        $methodAttributes = (new \ReflectionMethod($class, $method))->getAttributes(IsGrantedTool::class);
        $attributes = [];
        foreach (array_merge($classAttributes, $methodAttributes) as $attribute) {
            $attributes[] = $attribute->newInstance();
        }

        return $attributes;
    }

    private function denial(IsGrantedTool $attribute): ?AccessDeniedException
    {
        $accessDecision = new AccessDecision();
        $accessDecision->isGranted = false;
        if ($this->authorizationChecker->isGranted($attribute->attribute, null, $accessDecision)) {
            return null;
        }

        $message = $attribute->message ?? $accessDecision->getMessage();
        $exception = new AccessDeniedException($message, null, $attribute->exceptionCode ?? Response::HTTP_FORBIDDEN);
        $exception->setAttributes([$attribute->attribute]);
        $exception->setAccessDecision($accessDecision);

        return $exception;
    }

    /**
     * @return list<string>
     */
    private function calledTools(string $body): array
    {
        $payload = json_decode($body, true);
        if (!\is_array($payload)) {
            return [];
        }

        $messages = array_is_list($payload) ? $payload : [$payload];
        $names = [];
        foreach ($messages as $message) {
            if (!\is_array($message) || 'tools/call' !== ($message['method'] ?? null)) {
                continue;
            }

            $name = $message['params']['name'] ?? null;
            if (\is_string($name)) {
                $names[] = $name;
            }
        }

        return $names;
    }
}

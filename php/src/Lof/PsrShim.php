<?php
declare(strict_types=1);

// Minimal PSR-7 / PSR-15 interfaces, declared only when psr/http-message and psr/http-server-middleware are not installed
// (the SDK has no dependencies). When the real packages are present their interfaces are used instead. Only the methods
// the LOF middleware calls are declared here, so a real PSR implementation satisfies them.

namespace Psr\Http\Message {
    if (!interface_exists(StreamInterface::class)) {
        interface StreamInterface
        {
            public function __toString(): string;
        }
    }
    if (!interface_exists(UriInterface::class)) {
        interface UriInterface
        {
            public function getPath(): string;
        }
    }
    if (!interface_exists(MessageInterface::class)) {
        interface MessageInterface
        {
            /** @return string[][] */
            public function getHeaders(): array;

            public function getHeaderLine(string $name): string;

            public function withHeader(string $name, $value): static;

            public function getBody(): StreamInterface;
        }
    }
    if (!interface_exists(RequestInterface::class)) {
        interface RequestInterface extends MessageInterface
        {
            public function getMethod(): string;

            public function getUri(): UriInterface;
        }
    }
    if (!interface_exists(ServerRequestInterface::class)) {
        interface ServerRequestInterface extends RequestInterface
        {
            /** @return array<string,mixed> */
            public function getServerParams(): array;

            /** @return array<string,mixed> */
            public function getQueryParams(): array;

            public function getAttribute(string $name, $default = null);

            public function withAttribute(string $name, $value): static;
        }
    }
    if (!interface_exists(ResponseInterface::class)) {
        interface ResponseInterface extends MessageInterface
        {
            public function getStatusCode(): int;
        }
    }
}

namespace Psr\Http\Server {
    use Psr\Http\Message\ResponseInterface;
    use Psr\Http\Message\ServerRequestInterface;

    if (!interface_exists(RequestHandlerInterface::class)) {
        interface RequestHandlerInterface
        {
            public function handle(ServerRequestInterface $request): ResponseInterface;
        }
    }
    if (!interface_exists(MiddlewareInterface::class)) {
        interface MiddlewareInterface
        {
            public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface;
        }
    }
}

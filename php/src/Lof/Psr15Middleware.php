<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

require_once __DIR__ . '/PsrShim.php';

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 middleware around Guard. Works with any PSR-7 stack (Slim, Mezzio, Laminas, ...) without a hard dependency.
 *
 *   $app->add(new Psr15Middleware($guard, fn (int $status, array $headers, string $body) => $factory->createResponse($status)...));
 *
 * $responder builds the PSR-7 response for blocked requests. Options: ip_header (read the client IP from this header
 * instead of REMOTE_ADDR, only behind a trusted proxy), account (fn(ServerRequestInterface): ?string). Allowed requests
 * get the attributes `lof.request_id` and `lof.csp_nonce`, and the guard's security headers on the response.
 */
final class Psr15Middleware implements MiddlewareInterface
{
    /** @var callable */
    private $responder;

    /**
     * @param callable(int,array<string,string>,string):ResponseInterface $responder
     * @param array{ip_header?:string,account?:callable} $opts
     */
    public function __construct(private readonly Guard $guard, callable $responder, private readonly array $opts = [])
    {
        $this->responder = $responder;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $r = $this->guard->handle($this->normalize($request));
        if (!$r['allow']) {
            if ($r['delay_ms'] > 0) {
                usleep(min(10000, $r['delay_ms']) * 1000);
            }
            return ($this->responder)($r['status'], $r['headers'], $r['body']);
        }
        $response = $handler->handle($request->withAttribute('lof.request_id', $r['request_id'])->withAttribute('lof.csp_nonce', $r['csp_nonce']));
        foreach ($r['headers'] as $name => $value) {
            if ($response->getHeaderLine($name) === '') {
                $response = $response->withHeader($name, $value);
            }
        }
        return $response;
    }

    /** @return array<string,mixed> */
    private function normalize(ServerRequestInterface $request): array
    {
        $headers = [];
        foreach ($request->getHeaders() as $k => $v) {
            $headers[strtolower((string) $k)] = implode(', ', (array) $v);
        }
        $server = $request->getServerParams();
        $ip = (string) ($server['REMOTE_ADDR'] ?? '');
        $h = isset($this->opts['ip_header']) ? strtolower((string) $this->opts['ip_header']) : null;
        if ($h !== null && isset($headers[$h])) {
            $ip = trim(explode(',', $headers[$h])[0]);
        }
        $acct = isset($this->opts['account']) ? ($this->opts['account'])($request) : $request->getAttribute('lof.account');
        return [
            'method' => $request->getMethod(),
            'path' => $request->getUri()->getPath(),
            'query' => $request->getQueryParams(),
            'headers' => $headers,
            'ip' => $ip,
            'body' => (string) $request->getBody(),
            'account' => is_string($acct) ? $acct : null,
        ];
    }
}

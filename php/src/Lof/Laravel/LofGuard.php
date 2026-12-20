<?php
declare(strict_types=1);

namespace LinearJeph\Lof\Laravel;

use LinearJeph\Lof\Guard;

/**
 * Laravel route middleware around Guard. No Laravel classes are needed to load it (it only uses the request and
 * response methods Laravel provides), so installing this SDK never pulls Laravel in.
 *
 *   // app/Http/Kernel.php or bootstrap/app.php
 *   'lof' => \LinearJeph\Lof\Laravel\LofGuard::class,
 *   Route::middleware('lof')->post('/api/transfers', ...);
 *
 * Needs the Guard bound in the container: LofServiceProvider does that from config/lof.php.
 * The client IP is $request->ip(), which follows Laravel's trusted proxy settings.
 */
final class LofGuard
{
    public function __construct(private readonly Guard $guard)
    {
    }

    /** @param object $request an Illuminate\Http\Request @param \Closure $next @return mixed */
    public function handle($request, \Closure $next)
    {
        $headers = [];
        foreach ((array) $request->headers->all() as $k => $v) {
            $headers[(string) $k] = is_array($v) ? implode(', ', $v) : (string) $v;
        }
        $user = method_exists($request, 'user') ? $request->user() : null;
        $acct = is_object($user) && method_exists($user, 'getAuthIdentifier') ? (string) $user->getAuthIdentifier() : null;
        $r = $this->guard->handle([
            'method' => $request->getMethod(),
            'path' => '/' . ltrim((string) $request->getPathInfo(), '/'),
            'query' => (array) $request->query->all(),
            'headers' => $headers,
            'ip' => (string) $request->ip(),
            'body' => (string) $request->getContent(),
            'account' => $acct,
        ]);
        if (!$r['allow']) {
            if ($r['delay_ms'] > 0) {
                usleep(min(10000, $r['delay_ms']) * 1000);
            }
            return $this->respond($r['body'], $r['status'], $r['headers']);
        }
        $request->attributes->set('lof.request_id', $r['request_id']);
        $request->attributes->set('lof.csp_nonce', $r['csp_nonce']);
        $response = $next($request);
        foreach ($r['headers'] as $name => $value) {
            if (!$response->headers->has($name)) {
                $response->headers->set($name, $value);
            }
        }
        return $response;
    }

    /** @param array<string,string> $headers */
    private function respond(string $body, int $status, array $headers): object
    {
        if (class_exists(\Symfony\Component\HttpFoundation\Response::class)) {
            return new \Symfony\Component\HttpFoundation\Response($body, $status, $headers);
        }
        throw new \RuntimeException('symfony/http-foundation is required to answer blocked requests');
    }
}

<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Security response headers.
 *
 *   $r = Headers::secure(['report_uri' => '/csp-report']);
 *   $r['nonce'];     // put in <script nonce="..."> tags
 *   $r['headers'];   // name => value, ready to send
 *
 * Defaults: nonce-based CSP with `default-src 'self'`, `object-src 'none'`, `base-uri 'none'` and
 * `frame-ancestors 'none'`; HSTS for two years with includeSubDomains; nosniff; Referrer-Policy; a locked-down
 * Permissions-Policy; COOP and CORP. Options override or disable (false) any of them.
 */
final class Headers
{
    /**
     * @param array<string,mixed> $o csp (string|array<string,string>|false), nonce (string, default random), hsts_max_age,
     *                               hsts_preload, frame (DENY|SAMEORIGIN), referrer_policy, permissions_policy, coop, corp,
     *                               report_uri, report_only (bool), extra (array of more headers)
     * @return array{headers:array<string,string>,nonce:string}
     */
    public static function secure(array $o = []): array
    {
        $nonce = (string) ($o['nonce'] ?? B64::enc(random_bytes(16)));
        if (!preg_match('/\A[A-Za-z0-9_-]{16,}\z/', $nonce)) {
            throw new LofException('nonce must be at least 16 URL-safe characters');
        }
        $h = [];
        $csp = $o['csp'] ?? [];
        if ($csp !== false) {
            if (is_array($csp)) {
                $d = array_merge([
                    'default-src' => "'self'",
                    'script-src' => "'self' 'nonce-$nonce'",
                    'style-src' => "'self' 'nonce-$nonce'",
                    'img-src' => "'self' data:",
                    'connect-src' => "'self'",
                    'font-src' => "'self'",
                    'object-src' => "'none'",
                    'base-uri' => "'none'",
                    'form-action' => "'self'",
                    'frame-ancestors' => "'none'",
                ], $csp);
                if (isset($o['report_uri'])) {
                    $d['report-uri'] = (string) $o['report_uri'];
                }
                $parts = [];
                foreach ($d as $k => $v) {
                    if (preg_match('/[\r\n;]/', (string) $k . (string) $v)) {
                        throw new LofException('CSP directives cannot contain newlines or semicolons');
                    }
                    $parts[] = $k . ($v === '' ? '' : ' ' . $v);
                }
                $csp = implode('; ', $parts);
            }
            $h[!empty($o['report_only']) ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy'] = (string) $csp;
        }
        if (($o['hsts_max_age'] ?? 63072000) !== false) {
            $h['Strict-Transport-Security'] = 'max-age=' . (int) ($o['hsts_max_age'] ?? 63072000) . '; includeSubDomains' . (!empty($o['hsts_preload']) ? '; preload' : '');
        }
        $h['X-Content-Type-Options'] = 'nosniff';
        $h['X-Frame-Options'] = (string) ($o['frame'] ?? 'DENY');
        $h['Referrer-Policy'] = (string) ($o['referrer_policy'] ?? 'strict-origin-when-cross-origin');
        $h['Permissions-Policy'] = (string) ($o['permissions_policy'] ?? 'camera=(), microphone=(), geolocation=(), payment=(self), usb=(), interest-cohort=()');
        $h['Cross-Origin-Opener-Policy'] = (string) ($o['coop'] ?? 'same-origin');
        $h['Cross-Origin-Resource-Policy'] = (string) ($o['corp'] ?? 'same-origin');
        $h['X-Permitted-Cross-Domain-Policies'] = 'none';
        foreach ((array) ($o['extra'] ?? []) as $k => $v) {
            $h[(string) $k] = (string) $v;
        }
        foreach ($h as $k => $v) {
            if (preg_match('/[\r\n]/', $k . $v)) {
                throw new LofException('header values cannot contain newlines');
            }
        }
        return ['headers' => $h, 'nonce' => $nonce];
    }

    /** Cache-Control for responses that carry money or identity data. @return array<string,string> */
    public static function noStore(): array
    {
        return ['Cache-Control' => 'no-store, max-age=0', 'Pragma' => 'no-cache'];
    }
}

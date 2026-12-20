<?php
declare(strict_types=1);

// config/lof.php (publish with: php artisan vendor:publish --tag=lof-config)
return [
    // Server-side `ljk_` key with the `lof` scope. Never expose it to browsers or mobile apps.
    'api_key' => env('LJ_API_KEY'),
    'base_url' => env('LJ_BASE_URL', 'https://linearjeph.cc'),

    // Request guard (route middleware `lof`). Fails open by default: if LOF is unreachable, requests go through.
    'guard' => [
        'bundle_key' => env('LOF_BUNDLE_KEY'),   // lofbk_..., from POST net/bundle-key
        'fail_open' => true,
        'timeout_ms' => 800,
        'waf' => 'report',                        // off | report | block
        'max_body_bytes' => 1048576,
        'assess_routes' => [],                    // '/api/transfers' => 'transfer'
        'bot_routes' => [],                       // ['/login', '/api/**']
        'challenge_routes' => [],
        'tarpit' => false,
    ],
];

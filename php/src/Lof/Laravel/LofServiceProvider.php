<?php
declare(strict_types=1);

namespace LinearJeph\Lof\Laravel;

use LinearJeph\Lof\Api;
use LinearJeph\Lof\Guard;
use LinearJeph\Products\Client;

// Declared only when Laravel is installed, so loading the SDK never needs it.
if (class_exists(\Illuminate\Support\ServiceProvider::class)) {
    /**
     * Binds Client, Api (`$client->lof`) and Guard from config/lof.php. Auto-discovered through composer.json
     * `extra.laravel.providers`.
     */
    final class LofServiceProvider extends \Illuminate\Support\ServiceProvider
    {
        public function register(): void
        {
            $this->mergeConfigFrom(__DIR__ . '/config.php', 'lof');
            $this->app->singleton(Client::class, function ($app): Client {
                $c = (array) $app['config']->get('lof', []);
                return new Client($c['api_key'] ?? null, $c['base_url'] ?? null);
            });
            $this->app->singleton(Api::class, fn ($app): Api => $app->make(Client::class)->lof);
            $this->app->singleton(Guard::class, function ($app): Guard {
                $opts = (array) ($app['config']->get('lof.guard') ?? []);
                return new Guard($app->make(Api::class), array_filter($opts, static fn ($v) => $v !== null));
            });
        }

        public function boot(): void
        {
            if (method_exists($this->app, 'runningInConsole') && $this->app->runningInConsole()) {
                $this->publishes([__DIR__ . '/config.php' => $this->app->configPath('lof.php')], 'lof-config');
            }
        }
    }
}

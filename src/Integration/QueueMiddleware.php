<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Integration;

use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolverContract;
use Bugfix666\LaravelPostgresRls\Context\RlsContextContract;
use Closure;
use Illuminate\Container\Container;

/** Opt-in for short, DB-only jobs. Only an opaque reference is stored, no resolver or authorized claims. */
final readonly class QueueMiddleware
{
    public function __construct(private string $reference)
    {
        IdentityResolver::validateReference($reference);
    }

    public function handle(object $job, Closure $next): mixed
    {
        $container = Container::getInstance();
        $context = $container->make(LaravelContext::class);
        // Never authorize from hydrated ambient state; the job provides its own reference.
        $context->clear();
        try {
            $resolver = $container->make(IdentityResolverContract::class);
            $rls = $container->make(RlsContextContract::class);

            return $rls->transactionFor($resolver, $this->reference, fn () => $context->withReference(
                $this->reference, fn () => $next($job),
            ));
        } finally {
            $context->clear();
        }
    }
}

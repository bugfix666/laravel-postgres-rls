<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Integration;

use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Closure;
use Illuminate\Log\Context\Repository;
use LogicException;

/** Propagates an opaque hint, never database claims or a resolved identity. Hidden is not encrypted. */
final readonly class LaravelContext
{
    private const KEY = 'laravel-postgres-rls.identity-reference';

    public function __construct(private Repository $context) {}

    public function reference(): ?string
    {
        if (! $this->context->hasHidden(self::KEY)) {
            return null;
        }
        $reference = $this->context->getHidden(self::KEY);
        if (! is_string($reference)) {
            throw new LogicException('Invalid RLS identity reference in Laravel Context.');
        }
        IdentityResolver::validateReference($reference);

        return $reference;
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $operation
     * @return T
     */
    public function withReference(string $reference, Closure $operation): mixed
    {
        IdentityResolver::validateReference($reference);
        $previous = $this->reference();
        $this->context->addHidden(self::KEY, $reference);
        try {
            return $operation();
        } finally {
            $this->clear();
            if ($previous !== null) {
                $this->context->addHidden(self::KEY, $previous);
            }
        }
    }

    public function clear(): void
    {
        $this->context->forgetHidden(self::KEY);
    }
}

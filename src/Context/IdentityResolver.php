<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Context;

use Closure;
use InvalidArgumentException;

/** Explicit adapter for a trusted application authorization service. No cache or default identity. */
final readonly class IdentityResolver implements IdentityResolverContract
{
    /** @param Closure(string): Identity $authorize */
    public function __construct(private Closure $authorize) {}

    public function resolve(string $reference): Identity
    {
        self::validateReference($reference);

        return ($this->authorize)($reference);
    }

    public static function validateReference(string $reference): void
    {
        if (trim($reference) === '' || strlen($reference) > 512 || preg_match('/[\x00-\x1f\x7f]/', $reference)) {
            throw new InvalidArgumentException('Expected a nonempty bounded opaque identity reference.');
        }
    }
}

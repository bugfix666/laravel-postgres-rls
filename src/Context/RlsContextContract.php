<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Context;

use Closure;
use SensitiveParameter;

interface RlsContextContract
{
    public function supportsRls(): bool;

    public function setLocal(string $name, #[SensitiveParameter] string $value): void;

    /** @param array<string, string> $settings */
    public function setManyLocal(#[SensitiveParameter] array $settings): void;

    public function setSession(string $name, #[SensitiveParameter] string $value): void;

    /** @param array<string, string> $settings */
    public function setManySession(#[SensitiveParameter] array $settings): void;

    /** @param list<string> $names */
    public function clear(array $names): void;

    /**
     * @template T
     *
     * @param  list<string>  $names
     * @param  Closure(): T  $operation
     * @return T
     */
    public function runIsolatedSession(array $names, Closure $operation): mixed;

    /**
     * @template T
     *
     * @param  array<string, string>  $settings
     * @param  Closure(): T  $operation
     * @return T
     */
    public function transaction(#[SensitiveParameter] array $settings, Closure $operation): mixed;

    /**
     * @template T
     *
     * @param  string  $reference  Untrusted opaque reference.
     * @param  Closure(): T  $operation
     * @return T
     */
    public function transactionFor(IdentityResolverContract $resolver, string $reference, Closure $operation): mixed;
}

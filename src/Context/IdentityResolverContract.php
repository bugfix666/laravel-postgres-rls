<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Context;

interface IdentityResolverContract
{
    /** Resolve and authorize afresh; the reference is an untrusted hint, never a claim. Throw on denial. */
    public function resolve(string $reference): Identity;
}

<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Context;

use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Bugfix666\LaravelPostgresRls\Transaction\TransactionMarker;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

/** Validated immutable settings; construction alone does not establish authorization. */
final readonly class Identity
{
    /** @var array<string, string> */
    private array $settings;

    /** @param array<string, string> $settings */
    public function __construct(#[SensitiveParameter] array $settings)
    {
        if ($settings === []) {
            throw new InvalidArgumentException('Identity requires explicit RLS settings.');
        }
        self::validateSettings($settings);
        // Detach scalar values even if the input array contains PHP references.
        $copy = [];
        foreach ($settings as $name => $value) {
            $copy[$name] = $value;
        }
        $this->settings = $copy;
    }

    /** @return array<string, string> */
    public function settings(): array
    {
        return $this->settings;
    }

    /** @return array{settings: string} */
    public function __debugInfo(): array
    {
        return ['settings' => '[redacted]'];
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new LogicException('Do not serialize authorized RLS identity settings.');
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new LogicException('Resolve RLS identities afresh instead of deserializing them.');
    }

    /** @param array<mixed> $settings */
    public static function validateSettings(#[SensitiveParameter] array $settings): void
    {
        foreach ($settings as $name => $value) {
            if (! is_string($name) || ! is_string($value) || str_contains($value, "\0")) {
                throw new InvalidArgumentException('RLS settings require string names and NUL-free string values.');
            }
            SqlNames::setting($name);
            if ($name === TransactionMarker::SETTING) {
                throw new InvalidArgumentException('Reserved RLS ownership setting.');
            }
        }
    }
}

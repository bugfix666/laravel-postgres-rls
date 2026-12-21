#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="${RLS_TEST_ENV_FILE:-.env.pgbouncer}"
if [[ -f "$ENV_FILE" ]]; then
    # The file is a local shell-style env file created by the developer.
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
fi

required=(
    RLS_TEST_DATABASE
    RLS_TEST_DSN
    RLS_TEST_POOL_DSN
    RLS_TEST_OWNER_USER
    RLS_TEST_OWNER_PASSWORD
    RLS_TEST_APP_USER
    RLS_TEST_APP_PASSWORD
)
missing=()
for name in "${required[@]}"; do
    if [[ -z "${!name:-}" ]]; then
        missing+=("$name")
    fi
done

if (( ${#missing[@]} > 0 )); then
    printf 'PgBouncer test configuration is incomplete. Missing: %s\n' "${missing[*]}" >&2
    printf 'Copy env.pgbouncer.example to .env.pgbouncer, edit it, then run composer test:pgbouncer.\n' >&2
    printf 'Alternatively, export all seven RLS_TEST_* variables before running the command.\n' >&2
    exit 2
fi

if [[ ! "$RLS_TEST_DATABASE" =~ ^rls_test_[a-z0-9_]+$ ]]; then
    printf 'RLS_TEST_DATABASE must match rls_test_[a-z0-9_]+; refusing a non-disposable database name.\n' >&2
    exit 2
fi
for role_name in "$RLS_TEST_OWNER_USER" "$RLS_TEST_APP_USER"; do
    if [[ ! "$role_name" =~ ^rls_test_[a-z0-9_]+$ ]]; then
        printf 'Test role names must match rls_test_[a-z0-9_]+; refusing a non-test role.\n' >&2
        exit 2
    fi
done
if [[ "$RLS_TEST_OWNER_USER" == "$RLS_TEST_APP_USER" ]]; then
    printf 'RLS_TEST_OWNER_USER and RLS_TEST_APP_USER must be distinct roles.\n' >&2
    exit 2
fi
if [[ "$RLS_TEST_DSN" != pgsql:* || "$RLS_TEST_POOL_DSN" != pgsql:* ]]; then
    printf 'Both RLS_TEST_DSN and RLS_TEST_POOL_DSN must be PostgreSQL PDO DSNs.\n' >&2
    exit 2
fi
if [[ "$RLS_TEST_DSN" == "$RLS_TEST_POOL_DSN" ]]; then
    printf 'RLS_TEST_DSN must be direct PostgreSQL and RLS_TEST_POOL_DSN must be a different PgBouncer endpoint.\n' >&2
    exit 2
fi
if [[ ! -x vendor/bin/phpunit ]]; then
    printf 'PHPUnit is missing. Run composer install before composer test:pgbouncer.\n' >&2
    exit 2
fi

exec php vendor/bin/phpunit \
    --configuration=phpunit.pgbouncer.xml \
    --fail-on-skipped \
    --fail-on-incomplete \
    --fail-on-empty-test-suite

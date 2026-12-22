# Laravel PostgreSQL RLS

[![Latest Version on Packagist](https://img.shields.io/packagist/v/bugfix666/laravel-postgres-rls.svg?style=flat-square)](https://packagist.org/packages/bugfix666/laravel-postgres-rls)
[![CI](https://github.com/bugfix666/laravel-postgres-rls/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bugfix666/laravel-postgres-rls/actions/workflows/ci.yml)
![PHP](https://img.shields.io/badge/PHP-8.4-777BB4?logo=php&logoColor=white)
![Laravel](https://img.shields.io/badge/Laravel-13-FF2D20?logo=laravel&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-19-4169E1?logo=postgresql&logoColor=white)

**Package:** `bugfix666/laravel-postgres-rls` · **Namespace:** `Bugfix666\LaravelPostgresRls`

Laravel package for secure PostgreSQL Row-Level Security (RLS) and tenant data isolation.

It provides guarded connection-bound context, transaction lifecycle protection, migration-time policy helpers and runtime catalog audits. It does not authenticate users, authorize tenants, create database roles or replace application-level repository filters.

## Contents

- [Requirements and installation](#requirements-and-installation)
- [Architecture and threat model](#architecture-and-threat-model)
- [Package structure and responsibility boundaries](docs/architecture.md)
- [Configuration](#configuration)
- [Quick start](#quick-start)
- [Context lifecycle](#context-lifecycle)
- [Policy management](#policy-management)
- [Runtime security audit](#runtime-security-audit)
- [Public API](#public-api)
- [Security and deployment checklist](#security-and-deployment-checklist)
- [Testing and CI](#testing-and-ci)
- [Troubleshooting](#troubleshooting)
- [Release and license](#release-and-license)

## Requirements and installation

| Component | Declared requirement / verification scope |
| --- | --- |
| PHP | `^8.4` (PHP 8.4 baseline; other permitted versions not verified) |
| Laravel / Illuminate | `^13.0`: database, support, console |
| Extensions | PDO, `pdo_pgsql` |
| PostgreSQL | RLS-capable PostgreSQL; project integration target `19.0` as pinned by the source project |
| Connection | Non-persistent, unsplit writer; default session-affine, opt-in transaction-only candidate (native proxy acceptance pending) |
| Tests | PHPUnit `^12.5`; disposable PostgreSQL with separate owner/runtime roles |

The source is maintained in the [public GitHub repository](https://github.com/bugfix666/laravel-postgres-rls). The installation example below uses a local Composer path repository; configure a Composer or VCS repository separately when consuming the package from another project. CI verification covers the pinned environment described below, not every possible PostgreSQL or proxy deployment.


Merge these entries into the existing manifest, not replace the entire file. Resolve only the new dependency and commit the actual generated lock:

```bash
composer update bugfix666/laravel-postgres-rls --no-install --no-scripts --no-plugins
composer validate --strict --no-check-publish
composer install
php artisan package:discover
```

Review the lock diff before installation; never fabricate the lock or broadly update unrelated dependencies. The consuming Marketplace Operator AI project provides a guarded `make rls-package-lock` for its exact baseline. When installing from a configured Composer repository, use `composer require bugfix666/laravel-postgres-rls` and commit the generated lock file.

### Laravel discovery and standalone use

`RlsServiceProvider` is registered via Composer Laravel auto-discovery. If discovery is disabled, register `Bugfix666\LaravelPostgresRls\RlsServiceProvider::class` in `bootstrap/providers.php`. The provider binds `Context\RlsContext`, its `Context\RlsContextContract` alias, `RlsSchema`, `Security\RlsStatus` and `Security\PolicyInspector` as transient services. It also binds `Integration\LaravelContext` lazily; resolving that service requires the Log and Queue components provided by full Laravel. The same default or configured named database connection is used at resolution time. Do not retain context instances across tenant requests, reconnects or a change of default connection.

The provider installs the `GuardedPostgresConnection` resolver for Laravel's `pgsql` driver before connections are resolved. It rejects a competing resolver rather than silently replacing it. `RlsContext` requires this guarded connection; direct construction uses `new GuardedPostgresConnection($pdo, $database, $prefix, ['driver' => 'pgsql'])`. `RlsSchema` and `RlsStatus` also accept ordinary PostgreSQL connections. The Artisan integration requires a Laravel application. Restart long-lived workers after changing the package. This package intentionally rejects older unguarded integration patterns.

## Architecture and threat model

```mermaid
flowchart TD
    A[HTTP request or queue job] --> B[Application authentication and authorization]
    B --> C[Trusted tenant and actor values]
    C --> D[RlsContext or RlsContextContract]
    E[Reviewed Laravel migrations] --> F[RlsSchema]
    G[Artisan postgres-rls:status] --> H[RlsStatus catalog audit]
    D --> I[Single session-affine writer connection]
    F --> J[Migration owner connection]
    H --> I
    I --> K[(PostgreSQL RLS policies and GUCs)]
    J --> K
    B --> L[Repository tenant filters and ownership checks]
    L --> I
```

| Layer | Responsibility |
| --- | --- |
| Application | Authenticate, resolve and authorize tenant/actor; check membership, object ownership, permissions and revocation; scope repositories and jobs |
| Package | Validate identifiers and GUC names, set parameterized context, guard lifecycle, construct explicit policy DDL, inspect runtime catalog |
| PostgreSQL | Enforce actual policies and grants against the executing role and session |
| Operations | Separate runtime/migration/worker credentials; protect connection affinity; test, monitor and review policy changes |

RLS is **defense in depth**, not an authentication mechanism. A custom GUC can be changed by the SQL session. If an attacker obtains arbitrary SQL execution as the runtime role, or compromises a credential, tenant GUC-based isolation is not a security boundary against that attacker. Superusers and `BYPASSRLS` roles bypass RLS even with `FORCE`. Ordinary table owners can alter/drop their policies; do not make a runtime role an owner or grant membership in an owner role.

For role provisioning and threat cases see [database roles](docs/database-roles.md) and [security model](docs/security-model.md).

## Configuration

Publish the optional neutral configuration:

```bash
php artisan vendor:publish --tag=postgres-rls-config
```

```php
<?php

return [
    'connection' => null, // Laravel default connection; or e.g. 'pgsql'
    'status' => [
        'schema' => 'public',
        'tables' => [
            'orders' => ['orders_tenant'],
            'order_items' => ['order_items_tenant'],
        ],
    ],
];
```

- `connection`: `null` or a non-empty Laravel connection name. Always use the same connection for the context and business queries. The migration process must resolve the migration/owner connection, not a runtime role. Keep the default `null` in applications that switch their default connection by process.
- A dedicated session-affine migration connection can explicitly set `rls_migration_login` to its login role and `rls_migration_roles` to a nonempty list of reviewed PostgreSQL role names in the Laravel database connection configuration. The login must have PostgreSQL `SET` membership in each role. Both the login and delegated roles must be NOINHERIT and lack superuser, bypass-RLS, role/database creation and replication privileges. Only listed NOLOGIN delegated roles are accepted while the guarded transaction is active. The callback must restore the login role before returning. RLS contexts still require the login role and reject delegated roles. The default has no allowed role switches. Never put migration credentials, memberships or this configuration on the application/worker connection. Transaction pooling is unsupported for this migration policy.
- `status.schema`: schema for the catalog audit; `public` by default.
- `status.tables`: map of unqualified table name to an **exact** list of expected policy names. An empty list for an individual table checks that a permissive policy applies but does not detect policy-name drift. An empty map fails the audit.
- `status.policy_definitions`: optional exact reviewed definitions for the full policy inventory of a table.
- `status.strict_policies`: boolean, false for backward compatibility. Set true after the baseline is reviewed to require full coverage even without the CLI flag.
- The package configuration contains no application-specific GUC names or tables. Declare settings explicitly in application code. There is no setting to silently ignore non-PostgreSQL drivers or turn off mandatory FORCE in `enable()`.

Configuration is Laravel cache-compatible. After editing it in a deployment, rebuild the application's configuration cache and restart long-lived processes. An application can inject `RlsContextContract` for testing, while the concrete `RlsContext` remains available for existing consumers.

## Quick start

### 1. Provision roles

Create a separate migration/owner role and a runtime role that is not a superuser, cannot bypass RLS, cannot create roles/databases, has no table ownership or owner membership, has no database `TEMPORARY` privilege (including through `PUBLIC`), and has only necessary grants. A temporary schema is searched before ordinary schemas and can shadow unqualified table names; managed RLS scopes therefore reject temp privilege or an existing temp schema. Do not use the database administrator account as the Laravel runtime connection. See the [SQL provisioning example](docs/database-roles.md).

### 2. Create and protect a table in a migration

```php
use Bugfix666\LaravelPostgresRls\RlsSchema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

// Inside a reviewed migration running with the migration role.
DB::transaction(function (): void {
    Schema::create('orders', function (Blueprint $table): void {
        $table->uuid('id')->primary();
        $table->uuid('tenant_id')->index();
        $table->string('reference');
        $table->timestampTz('archived_at')->nullable();
    });

    app(RlsSchema::class)->protectTenantTable(
        table: 'public.orders',
        name: 'orders_tenant',
        column: 'tenant_id',
        setting: 'myapp.tenant_id',
    );
    // Grant only the operations required by this application.
    DB::statement('GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders TO app_runtime');
});
```

`protectTenantTable()` atomically enables RLS, forces it, and creates a policy with `USING` and `WITH CHECK`. It generates the equivalent of:

```sql
ALTER TABLE "public"."orders" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."orders" FORCE ROW LEVEL SECURITY;
CREATE POLICY "orders_tenant" ON "public"."orders" FOR ALL
    USING ("tenant_id" = NULLIF(pg_catalog.current_setting('myapp.tenant_id', true), '')::uuid)
    WITH CHECK ("tenant_id" = NULLIF(pg_catalog.current_setting('myapp.tenant_id', true), '')::uuid);
```

Missing or empty context is treated as `NULL` by this predicate; no rows match. Malformed UUID/integer values produce a database error rather than disabling the predicate. Policy expressions, not the package, determine which rows are visible. PostgreSQL privileges still apply; RLS does not grant access by itself.

### 3. Execute an authorized query (preferred)

```php
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use Illuminate\Support\Facades\DB;

// Resolve and authorize $tenantId server-side before entering this operation.
$connection = DB::connection('pgsql');
$context = new RlsContext($connection);

$orders = $context->transaction(
    ['myapp.tenant_id' => $tenantId, 'myapp.actor_id' => $actorId],
    fn () => $connection->table('orders')->where('tenant_id', $tenantId)->get(),
);
```

`transaction()` owns an outermost transaction and uses one parameterized SQL statement for all local settings. It validates the complete input before opening the scope, does not implicitly retry a business callback, checks the writer, transaction depth and a random transaction-local ownership marker before queries and commit, and clears the declared context on exit. A callback must not manually commit/roll back the helper-owned transaction. Return materialized data, not a lazy query/cursor that executes after scope exit.

## Context lifecycle

### Transaction-local scope

```mermaid
sequenceDiagram
    participant App as Authorized application
    participant R as RlsContext
    participant DB as Writer PDO / PostgreSQL
    App->>R: transaction(settings, callback)
    R->>R: Validate settings and acquire scope guard
    R->>DB: Clear declared session GUCs
    R->>DB: BEGIN
    R->>DB: Set local context and ownership marker
    R->>App: Execute callback on guarded connection
    App->>R: Query through guarded connection
    R->>DB: Verify writer and ownership marker
    alt Callback succeeds and owned depth is intact
        R->>DB: Execute scoped query
        R->>DB: COMMIT
    else Exception or leaked transaction
        R->>DB: Roll back owned transaction
    end
    R->>DB: Clear declared GUCs
    alt Writer changed or cleanup failed
        R->>R: Disconnect and throw
    else Cleanup succeeds
        R->>R: Release guard and return result or original error
    end
```

If the application already owns a transaction, use `setLocal()` or `setManyLocal()` in that same transaction instead of nesting `transaction()`:

```php
$connection->transaction(function () use ($context, $connection, $tenantId, $actorId): void {
    $context->setManyLocal([
        'myapp.tenant_id' => $tenantId,
        'myapp.actor_id' => $actorId,
    ]);
    // Explicit repository filters still required.
    $connection->table('orders')->where('tenant_id', $tenantId)->update(['reference' => 'updated']);
});
```

The caller owns commit/rollback and must not rely on savepoint release as if it ended the outer transaction. The guarded driver's `transaction()` callbacks verify a transaction-local marker (also when used directly by the application), disallow premature completion and forbid reconnect/routing changes. A manually opened transaction using low-level setters does not get the same callback-ownership guarantee; prefer the callback API. Local GUC values can persist until the outer transaction ends; rolling back to a savepoint can restore earlier values. `setManyLocal([])` is a no-op on a valid active transaction; empty `transaction([])` is rejected because the scope must name its settings.

### Session scope (only when justified)

For a request that cannot reasonably hold a transaction open, use a dedicated, non-persistent, session-affine connection. Begin the session scope at depth zero. Session setters are valid only inside that scope and outside any transaction. A typical membership flow first resolves access in a short transaction with an actor context, then sets the trusted session values. Reauthorize writes inside their own transactions.

```php
$result = $context->runIsolatedSession(
    ['myapp.actor_id', 'myapp.tenant_id'],
    function () use ($context, $connection, $actorId, $requestedTenantId) {
        $access = $connection->transaction(function () use ($context, $actorId, $requestedTenantId) {
            $context->setLocal('myapp.actor_id', $actorId);
            return resolveAuthorizedMembership($actorId, $requestedTenantId);
        });

        $context->setManySession([
            'myapp.actor_id' => $actorId,
            'myapp.tenant_id' => $access->tenantId,
        ]);

        return $connection->table('orders')->where('tenant_id', $access->tenantId)->get();
    },
);
```

`resolveAuthorizedMembership()` is application-owned pseudocode, not a library method. Reject unauthorized requests before setting tenant scope. Never trust a browser header, client body, job payload or AI response as an authorized tenant ID.

```mermaid
flowchart TD
    A[Validate all setting names] --> B{Already scoped or unsafe PDO?}
    B -- Yes --> X[Reject]
    B -- No --> C[Pin writer and register allowed names]
    C --> D[Clear named settings]
    D --> E[Run authorized callback]
    E --> F{Writer and transaction state valid?}
    F -- No --> Y[Disconnect and throw]
    F -- Yes --> G[Roll back leaked transactions]
    G --> H[Clear named settings]
    H --> I{Cleanup succeeded?}
    I -- No --> Y
    I -- Yes --> J[Release guard]
    J --> K{Callback threw or leaked transaction?}
    K -- Yes --> L[Throw; never return rolled-back success]
    K -- No --> M[Return result]
```

All setting names used through any `RlsContext` for the scoped connection must be declared. The package rejects overlapping scopes on the same connection object or resolved writer PDO, verifies the writer at query boundaries, rejects read/direct PDO routing, blocks reconnect and replacement, and checks Laravel/PDO transaction state. If an invariant fails, catching the exception inside the callback does not restore authority. The guard is in-process; it does not coordinate arbitrary concurrent code or other processes. Direct PDO and arbitrary SQL are trusted-code escape hatches: the marker detects a replaced transaction before the next guarded query or successful callback return, but cannot undo a raw COMMIT that already happened. An extra marker query per protected transaction query adds overhead; benchmark it on the target infrastructure. Never use raw `set_config`, `SET ROLE`, raw transaction control, `DB::purge()`, `DB::reconnect()` or a different connection inside a scope.

Run production request scopes outside caller transactions. An existing caller-owned transaction is supported for controlled integration/test scenarios: its depth is preserved and its rollback may restore pre-scope GUC values. This is **not** a guarantee that cleanup survives a later outer rollback. Direct `setSession()` and `setManySession()` outside a scope are low-level APIs; callers must arrange their own cleanup and connection affinity.

### HTTP, queues, Horizon and long-lived workers

- Create/resolve a context per authorized request/job. Wrap the complete database operation, not just its first query.
- Materialize query results and finish streaming operations before releasing context. A lazy collection, cursor, deferred callback or streamed response must not perform scoped queries after cleanup.
- Do not share a scoped connection between concurrent coroutines/fibers, or multiplex different tenants on one physical session. Use isolated connections/processes; Octane/Horizon compatibility must be verified by the host.
- After a lost connection or failed cleanup, abort the request/job, discard the connection and restart the entire operation only if its idempotency/reconciliation contract permits. No implicit application callback retry is provided.
- Persistent PDO, read/write split and statement pooling remain unsupported. Session scopes require physical affinity and verified reset behavior. The separate transaction-only candidate is documented below; native proxy acceptance is pending. The package cannot identify every proxy topology or prevent application SQL from executing on another connection.

## Policy management

`RlsSchema` works on a migration/owner connection. Prefer schema-qualified names to avoid `search_path` ambiguity. `enable()` and `disable()` execute their paired DDL inside a transaction; `protectTenantTable()` groups enable/force/policy in one transaction. When used in an existing migration transaction Laravel may use savepoints. Wrap table creation, policy and grants in the same migration. Never call DDL from ordinary HTTP/job paths or edit applied migration history to retrofit the package.

### Commands and predicates

| Command | `USING` | `WITH CHECK` | Interpretation |
| --- | --- | --- | --- |
| `All` | Required | Required | Explicit read and write constraint |
| `Select` | Required | Forbidden | Row visibility |
| `Insert` | Forbidden | Required | New row validation |
| `Update` | Required | Required | Existing row visibility and new row validation |
| `Delete` | Required | Forbidden | Which rows can be removed |

The library intentionally requires explicit predicates rather than relying on implicit PostgreSQL defaults. Policy commands and modes are enums. `roles: []` means `PUBLIC` policy audience (not a grant). Role identifiers, table and column names are quoted and validated; accepted identifiers use ASCII letters/digits/underscore, with a letter/underscore first and 63-byte limit. GUC names are qualified lowercase identifiers, for example `myapp.tenant_id`. `settingExpression()` accepts only `text`, `uuid`, `integer`, `bigint`.

```php
use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use Bugfix666\LaravelPostgresRls\RlsSchema;

$schema = app(RlsSchema::class);
$schema->createPolicy(
    table: 'public.outbox',
    name: 'outbox_insert',
    check: 'tenant_id = '.RlsSchema::settingExpression('myapp.tenant_id', 'uuid'),
    command: PolicyCommand::Insert,
    roles: ['app_runtime'],
);

$schema->createPolicy(
    table: 'public.orders',
    name: 'active_orders_only',
    using: 'archived_at IS NULL',
    command: PolicyCommand::Select,
    roles: ['app_runtime'],
    mode: PolicyMode::Restrictive,
);
```

The raw `using` and `check` expressions must be trusted, reviewed migration SQL, not strings composed from untrusted input. The restrictive example additionally hides archived rows for SELECT and may also affect UPDATE/DELETE that require SELECT permission; validate the intended CRUD behavior. PostgreSQL combines applicable permissive policies by OR and restrictive policies by AND, with at least one permissive policy required for access.

```mermaid
flowchart LR
    A[Applicable permissive policies] --> OR[OR: at least one allows]
    B[Applicable restrictive policies] --> AND[AND: all must allow]
    OR --> C{Both conditions true?}
    AND --> C
    C -- Yes --> D[Row allowed if SQL privileges also permit]
    C -- No --> E[Row denied]
```

### Expected tenant policy behavior (example, not benchmark)

For two tenants A and B using only the simple tenant policy above:

| Context / action | Rows of A | Rows of B |
| --- | --- | --- |
| No context, SELECT | Hidden | Hidden |
| Context A, SELECT/UPDATE/DELETE | Visible if grants permit | Hidden |
| Context A, INSERT | Allowed if grants permit | Rejected |
| Context A, change A row's tenant to B | Rejected | — |
| Context B, SELECT | Hidden | Visible if grants permit |

Other application policies may intentionally allow actor-based or technical worker access. Review actual predicates and grants rather than assuming this simple matrix applies to all tables.

## Runtime security audit

Run with the **actual application runtime credentials**, outside a transaction, after migrations:

```bash
php artisan postgres-rls:status --no-interaction
php artisan postgres-rls:status --connection=pgsql --schema=public --table=orders --table=order_items
```

The command returns `0` only when all requested catalog checks pass, and `1` when a check fails or inspection cannot complete. The default audit must have a nonempty configured table inventory. Explicit `--table` values select a targeted subset (unconfigured tables are checked for presence and applicable policy; configured exact inventories remain in effect). Use the full configured inventory for release gates, not a targeted subset.

Checks:

| Category | Audit criteria |
| --- | --- |
| Role | Current role equals session/login role, `row_security` on, schema USAGE, no database TEMPORARY privilege or existing temp schema |
| Privileges | No reachable superuser/BYPASSRLS/CREATEDB/CREATEROLE/replication roles or listed broad/server-access roles; no effective database CREATE/TEMPORARY or CREATE on any non-system schema |
| Tables | Exist as ordinary/partitioned tables; ENABLE and FORCE RLS; runtime cannot be owner or member of owner role |
| Grants | No reachable TRUNCATE/REFERENCES/TRIGGER privileges, including column-level REFERENCES; MAINTAIN is also rejected on PostgreSQL 17+ |
| Policies | At least one applicable permissive policy; exact expected policy names when configured (missing and unexpected names fail) |

Illustrative CLI output (not a test result):

```text
PostgreSQL RLS catalog audit: example / app_runtime
+----------------------------------------------------+--------+
| Check                                              | Result |
+----------------------------------------------------+--------+
| Current role equals login role                     | PASS   |
| row_security is on                                 | PASS   |
| public.orders ENABLE RLS                           | PASS   |
| public.orders FORCE RLS                            | PASS   |
| public.orders exact policy-name inventory          | FAIL   |
+----------------------------------------------------+--------+
RLS catalog audit failed.
```

`RlsStatus::inspect($schema, $tables, $definitions = [], $strictPolicies = false)` exposes structured results for programmatic use, without a Laravel console. The command deliberately avoids printing database exception messages that could include sensitive bindings or credentials. Inspect the configuration and use secure developer-side diagnostics to investigate a failure.

### Exact policy-definition audit

The existing name-only API remains compatible. For security-sensitive deployments, add reviewed catalog definitions to `postgres-rls.status.policy_definitions` and use the strict gate:

```bash
php artisan postgres-rls:status --strict-policies --json --no-interaction
```

A missing definition for any selected table fails the strict audit. Set `status.strict_policies` to `true` to enforce the same gate without a CLI flag. A supplied definition map must cover the entire configured policy-name inventory of that table, not a subset. The audit compares command, mode, role set, `USING` and `WITH CHECK` independently; unexpected and missing policy names still fail. `null` means a missing catalog predicate, not SQL `NULL` or `true`. `PUBLIC` is the special pseudo-role; ordinary roles use PostgreSQL `quote_ident` output (e.g. `runtime_role`, or `"CaseSensitive"`). Role order is ignored. Predicate text is compared byte-for-byte, without unsafe whitespace or SQL normalization. Reports contain check names and booleans, not predicate values. JSON output reports whether the audit was targeted and whether strict mode was requested, with exit code 1 on failure.

Example configuration for an independently reviewed **synthetic** policy (not a tenant policy):

```php
'policy_definitions' => [
    'audit_probe' => [
        'probe_select' => [
            'command' => 'SELECT',
            'mode' => 'RESTRICTIVE',
            'roles' => ['app_runtime'],
            'using' => 'false',
            'check' => null,
        ],
    ],
],
```

A restrictive policy also needs an applicable permissive policy; include every such policy in the actual table's definition map. Obtain canonical definitions from a clean disposable database created by the reviewed migrations, using the same PostgreSQL major version and search path as the audit. Review them against the migration source before committing them. Never automatically bless a production snapshot to fix a failed audit. A read-only catalog export query is supplied in [docs/policy-baseline.sql](docs/policy-baseline.sql); its output is a candidate for review, not a trusted baseline. No DDL is performed by the status command.

### Typed identity resolution and optional Laravel integrations

Use `Context\Identity` for validated, immutable settings and `Context\IdentityResolverContract` for application-owned authorization. The convenience `IdentityResolver` implements that contract with a trusted callback. Resolve each opaque reference anew, before opening the transaction. No default resolver is registered.

```php
use Bugfix666\LaravelPostgresRls\Context\Identity;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Bugfix666\LaravelPostgresRls\Context\RlsContextContract;

$resolver = new IdentityResolver(
    fn (string $reference): Identity => new Identity(
        $authorizedScopeResolver->resolveSettings($reference),
    ),
);
$result = app(RlsContextContract::class)->transactionFor(
    $resolver,
    $serverIssuedReference,
    fn () => Order::on('tenant')->get(),
);
```

The application authorization service in this example is your own implementation; it must authenticate the actor, verify current membership/permissions and resource ownership, and deny invalid or revoked references. Identity construction itself is not authorization. Do not query tenant-protected resources without an authorized context. Use the same configured writer connection throughout the callback, materialize results before returning, and do not put external effects inside the transaction. The explicit `transaction(settings, callback)` API remains useful for callers that already own authorization; it is not a legacy compatibility layer.

With full Laravel installed, `Integration\LaravelContext` stores **only an opaque, non-secret reference** in hidden Laravel Context. `withReference()` restores the previous value even on exceptions. Hidden context is serialized by Laravel and is not encryption. It is an untrusted hint, never a source of authorized GUC settings. The `Identity` object explicitly rejects PHP serialization.

For short database-only queue jobs, bind `IdentityResolverContract` to your own reauthorizing resolver in the consuming application's service provider. Opt in per job:

```php
use Bugfix666\LaravelPostgresRls\Integration\QueueMiddleware;

public function middleware(): array
{
    return [new QueueMiddleware($this->authorizedJobReference)];
}
```

The middleware resolves dependencies at execution, discards any stale ambient reference, calls the resolver with the job-specific reference before the transaction, and clears the hidden key on success or exception. It does not automatically attach to jobs, serialize authorized settings or allow fallback to a previous identity. Do not use it to wrap network/provider calls, streamed responses, long-running operations, nested synchronous job dispatch or jobs that already own their transaction; preserve those use-case boundaries explicitly. The resolver is responsible for binding the reference to the original job/actor and checking current permissions. The existing Marketplace Operator AI workers retain their dedicated authorization and transaction boundaries.

### Native Blueprint integration

The guarded PostgreSQL connection installs `Integration\RlsBlueprint` on its own schema builder, not global macros. The RLS declaration is compiled after native table/column statements. When RLS DDL is present, the complete build runs in one transaction (or a nested savepoint); in Laravel pretend mode only SQL is collected. Do not combine RLS DDL and a table rename/drop in the same blueprint. `RlsSchema` remains the direct migration execution API; both paths use the same validated `Schema\PolicySql` compiler.

```php
use Bugfix666\LaravelPostgresRls\Integration\RlsBlueprint;
use Illuminate\Support\Facades\Schema;

Schema::create('orders', function (RlsBlueprint $table): void {
    $table->uuid('id')->primary();
    $table->uuid('tenant_id');
    $table->protectTenant('tenant_policy', 'tenant_id', 'example.tenant_id');
});
```

Other Blueprint methods: `enableRls()` (ENABLE + FORCE), `createRlsPolicy()`, `alterRlsPolicy()`, `dropRlsPolicy()` and explicit destructive `disableRls()`. Policy predicates are trusted migration source, not interpolated request/LLM values. Use the direct migration connection, not a transaction-pooled runtime. A builder whose resolver has been replaced by application code will not have the typed RLS Blueprint; do not override the package resolver for an RLS migration.

In reviewed migrations, update existing policies without dropping them:

```php
$schema->alterPolicy('public.orders', 'tenant_policy',
    using: $reviewedReadPredicate,
    check: $reviewedWritePredicate,
    roles: ['app_runtime'],
);
```

`null` leaves a field unchanged, `roles: []` explicitly selects PUBLIC. PostgreSQL does not permit changing a policy command or mode with `ALTER POLICY`; use a reviewed transactional migration if those must change. `RlsStatus` is also injectable from the Laravel container.

**Audit limitations:** the command reads catalog metadata, not data. It does not prove arbitrary predicate correctness, command-by-command grants or tenant isolation, detect SQL injection, analyze security-definer functions/views, verify child/partition direct grants, or audit unlisted schemas/tables. The legacy name-only inventory does not detect same-name predicate changes. Configure reviewed definitions and use `--strict-policies` to detect exact catalog drift. This is not SQL semantic equivalence or a proof of authorization. Membership checks conservatively treat all `MEMBER` relationships as potentially dangerous even if PostgreSQL membership options prevent SET/INHERIT, so a safe deployment may fail the strict check and require a role redesign/review. The catalog can change between queries; run during a controlled deployment with no concurrent DDL. Keep real non-owner acceptance tests as a separate gate.

## Public API

| Class / interface | Method | Contract |
| --- | --- | --- |
| `RlsContext`, `RlsContextContract` | `supportsRls(): bool` | Driver check only, not a health/security guarantee |
| | `setLocal(name, value): void` | One transaction-local GUC, active transaction required |
| | `setManyLocal(settings): void` | Validate entire map and set all local GUCs in one SQL statement |
| | `setSession(name, value): void` | One GUC in a managed session scope outside transactions |
| | `setManySession(settings): void` | Set a validated session map only within a managed session scope outside transactions |
| | `clear(names): void` | Empty listed session/local values, disconnect on SQL cleanup failure |
| | `runIsolatedSession(names, callback): mixed` | Start at depth zero, guard, clear, execute, roll back leaks, clear and release |
| | `transaction(settings, callback): mixed` | Own outermost transaction with trusted local GUCs |
| `RlsContext` | `transactionFor(resolver, reference, callback): mixed` | Resolve authorized settings per invocation and use the guarded transaction |
| `RlsSchema` | `enable(table): void` / `disable(table): void` | Atomic ENABLE+FORCE / NO FORCE+DISABLE (explicit destructive down operation) |
| | `protectTenantTable(table, name, column, setting, type='uuid'): void` | Atomic enable/force and tenant policy |
| | `createTenantPolicy(table, name, column, setting, type='uuid'): void` | Create read/write policy (does not enable RLS) |
| | `createPolicy(table, name, using=null, check=null, command=All, roles=[], mode=Permissive): void` | Explicit policy creation |
| | `alterPolicy(table, name, using=null, check=null, roles=null): void` | Explicit ALTER POLICY; null leaves a field unchanged |
| | `dropPolicy(table, name): void` | Drop named policy if it exists |
| | `settingExpression(name, type='text'): string` | Qualified setting and allow-listed cast SQL expression |
| `RlsStatus` | `inspect(schema, tables, definitions=[], strictPolicies=false, completeSchema=false): array` | Read-only catalog report: `role`, `database`, `checks` (`check`, `passed`) |

Settings maps are `array<string,string>`; numeric, null, array/object and NUL-containing values are rejected. Convert authorized identifiers explicitly to strings before calling. `clear()` and session scope names are lists of strings, duplicates are deduplicated. Invalid names/predicates/config throw `InvalidArgumentException`; unsupported drivers, scope/transaction violations throw `LogicException`; database/DDL failures propagate. Cleanup errors take priority over a successful result; if cleanup fails after a commit, the database write may already be durable. Do not blindly retry it.

### Complete schema audit

The full `postgres-rls:status --strict-policies --json` command additionally compares the entire inventory of RLS-enabled/forced tables in the configured schema. A missing, disabled or unexpected RLS table fails the full inventory check. Targeted `--table` runs intentionally do not claim complete schema coverage. Direct callers can request this independently with `completeSchema: true`. This is not a discovery mechanism for tenant tables whose RLS was never enabled; the expected inventory still needs review.

## Security and deployment checklist

- [ ] Runtime credentials distinct from admin/migrator/owner; no `BYPASSRLS` or privilege escalation paths.
- [ ] Every tenant table is protected, including partitions/direct entry points as appropriate. All applicable `USING`/`WITH CHECK` policies and grants reviewed.
- [ ] Tenant/actor trusted through server-side authorization; explicit repository predicates, membership checks and queue fencing remain enabled.
- [ ] Scope runs on one non-persistent, unsplit writer with the declared pooling topology; no concurrent tenant sharing, connection switching or raw GUC/role control.
- [ ] Sensitive settings, bindings, invitation tokens and credentials excluded from query logs, exception rendering, Telescope/debug tooling and error reporting. `SensitiveParameter` does not redact query listeners.
- [ ] Reviewed canonical policy definitions committed; strict catalog command succeeds under actual runtime role for the full inventory.
- [ ] Real PostgreSQL CRUD, missing-context, cross-tenant, exception, rollback and long-lived-worker tests pass; tests are not silently skipped.
- [ ] Check the actual generated Composer lock and dependency security review; restart workers after deployment.
- [ ] Review indexes and query plans with representative workloads before making performance claims.

The package does not collect usage telemetry or send data to external services. It performs SQL against the provided database. A native scope microbenchmark is included; no measured performance charts or benchmark results are claimed before execution. Mermaid diagrams describe architecture and lifecycle, not measured throughput.

## Testing and CI

From the standalone package directory:

```bash
composer install
composer validate --strict --no-check-publish
composer test
composer test:contracts
composer analyse
```

Unit tests exercise input validation, parameterized writer SQL, batch operations, explicit commands/modes, unsafe scopes and transaction boundaries, cleanup/disconnect failures and catalog report construction using connection/PDO doubles. They cannot establish real PostgreSQL policy semantics.

For integration testing, provision an explicitly disposable database named `rls_test_*` and two distinct roles named `rls_test_*`: a non-superuser/non-BYPASSRLS owner with schema CREATE, and a non-owner runtime role with schema USAGE and without dangerous grants or owner membership. See [database roles](docs/database-roles.md). No production database or real customer credentials may be used.

```bash
export RLS_TEST_DSN='pgsql:host=127.0.0.1;port=5432;dbname=rls_test_package'
export RLS_TEST_DATABASE=rls_test_package
export RLS_TEST_OWNER_USER=rls_test_owner
export RLS_TEST_APP_USER=rls_test_app
export RLS_TEST_MIGRATION_ROLE=rls_test_migration_guard
export RLS_TEST_UNSAFE_MIGRATION_ROLE=rls_test_unsafe_guard
# Inject RLS_TEST_OWNER_PASSWORD and RLS_TEST_APP_PASSWORD from the test secret store.
composer test:pgsql
# All contract, static analysis, PHPUnit and native gates in order:
composer verify
# Native synthetic microbenchmark; no customer data:
composer benchmark -- 30
```

The integration suite creates/drops only a random synthetic table. It validates actual runtime/owner roles, FORCE, cross-tenant CRUD, missing-context and batch cleanup, leaked savepoint rollback, positive/negative policy inventory and exact-definition diagnostics (including same-name drift), resolver freshness, atomic rollback when policy DDL fails, guarded ordinary Laravel transactions, raw rollback/reopen detection and forbidden reconnect. It refuses to pass when the integration suite is skipped. `phpunit.pgsql.xml` is separate from the unit suite.

### Synthetic benchmark

`tools/benchmark.php` compares ordinary Laravel transaction-local GUC access, the guarded connection and a managed RLS scope. It uses only synthetic `current_setting()` reads (0, 1 and 10 reads per transaction), reports sample count, median, p95 and minimum latency, and writes JSON to standard output. It does not benchmark table queries, concurrent traffic or application throughput.

The benchmark requires `RLS_TEST_DATABASE`, `RLS_TEST_DSN`, `RLS_TEST_APP_USER` and `RLS_TEST_APP_PASSWORD`, using a disposable `rls_test_*` database and restricted runtime role. `RLS_TEST_POOL_DSN` is optional; when supplied, a fourth case measures the dedicated PgBouncer transaction-pooling path. It must be a distinct DSN to the same disposable database. The benchmark creates no tables and must never target production:

```bash
php tools/benchmark.php 30 > benchmark.json
# Or use the Composer script:
composer benchmark -- 30
```

After a successful run, CI uploads the JSON report as a build artifact (14-day retention). A failed benchmark is a failed measurement, not a performance result; do not infer overhead or throughput from a partial run.

For the separate real PgBouncer test, provision a disposable one-backend transaction pool and configure the seven `RLS_TEST_*` variables. The local runner loads `.env.pgbouncer` automatically; start with `cp env.pgbouncer.example .env.pgbouncer` and follow [`docs/pgbouncer-testing.md`](docs/pgbouncer-testing.md). The command does not create infrastructure or accept a production endpoint.

A standalone GitHub Actions workflow is provided in `.github/workflows/ci.yml` for PHP 8.4 / Laravel 13 and the project's pinned PostgreSQL integration target. It provisions disposable PostgreSQL and PgBouncer services, then runs the package checks and synthetic benchmark. The latest completed workflow run on `main` passed, including PostgreSQL integration, PgBouncer transaction-pooling checks and the synthetic benchmark. This verifies the pinned CI environment only; it is not a blanket compatibility guarantee for arbitrary production topologies. Add other Laravel/PHP/PostgreSQL versions only with actual dependency-resolution and integration evidence.

See [release verification and reviewed baselines](docs/release-verification.md) for exact evidence requirements, supported deployment boundaries and the isolated baseline workflow.

In Marketplace Operator AI, the root application uses the existing `make rls-package-lock`, `make up`, `make test-backend`, `make test-outbox-postgres`, `make verify-local` gates. `make artisan ARGS='postgres-rls:status --no-interaction'` runs the configured catalog audit on the active runtime connection. The app acceptance test checks the existing 45 RLS tables; it also exercises the CLI positive/negative paths. No historical migrations or grants are rewritten.

## Troubleshooting

| Symptom | Check / action |
| --- | --- |
| `PostgreSQL is required` | Use a `pgsql` connection. SQLite is not a substitute for RLS; host-specific unit-test adapters must be explicitly test-only. |
| `Transaction-local ... requires an active transaction` | Use `transaction()` or open the caller transaction before `setLocal()`. |
| `read/write split` or `non-persistent` | Remove reader PDO/persistent PDO options for the scoped connection. |
| `Overlapping RLS ...` | Remove nested or concurrent session scopes; use `setLocal()` only within the declared caller context. |
| `RLS setting was not declared` | List every package-managed GUC in the owning scope before entry; never silently add untracked values. |
| `live writer PDO` | The connection was disconnected; discard/resolve it afresh outside the scope before starting another operation. |
| `writer connection changed`, `PDO routing change`, `Reconnect is forbidden` | Abort/discard the scope. Only retry as a new authorized operation with an idempotency contract. |
| `owned transaction depth` or `rolled back` | The callback manually closed or leaked a transaction. Fix transaction ownership. Already committed operations cannot be undone by this exception. |
| No rows returned | Verify runtime role, authorized tenant value, same PDO/connection, `NULLIF` predicate, grants and actual policy definitions. Do not disable RLS to fix the symptom. |
| PostgreSQL `42501` | A policy or privilege denied the operation; inspect actual grants and both predicates. |
| Audit fails on privileges | Remove dangerous reachable roles or grants using reviewed role migrations/runbooks; do not relax the audit to make it green. |
| Audit fails on inventory | Compare deployed `pg_policy` names/definitions to the reviewed migration and expected configuration. Do not update the expected list just to mask unexpected policies. |
| CLI not found | Verify actual Composer install, discovery, config and the service provider; clear/rebuild application caches. |

## Release and license

See [CHANGELOG.md](CHANGELOG.md) and [LICENSE.md](LICENSE.md). Tagged source releases are available through [GitHub Releases](https://github.com/bugfix666/laravel-postgres-rls/releases). Before distributing the package, reconcile the license declared in `composer.json` with the repository's `LICENSE.md`; the current declarations are inconsistent. A successful CI run does not certify an arbitrary production topology.

## Transaction-only PgBouncer pooling (experimental)

For a dedicated transaction-mode PgBouncer connection, set these keys in that Laravel database connection configuration:

```php
'rls_pooling' => 'transaction',
'rls_settings' => ['app.tenant_id', 'app.user_id'],
'rls_search_path' => ['public'], // exact effective current_schemas(false) order
'options' => [\Pdo\Pgsql::ATTR_DISABLE_PREPARES => true],
```

Remove `search_path`, `schema`, `timezone`, `isolation_level`, `synchronous_commit`, and `server_options` from this connection; use reviewed role/database defaults. Use a dedicated pool and nonpersistent writer with no read/direct split. Do not mix session-based clients into the pool. Never run migrations or catalog status using this connection: use a separate direct connection with appropriate restricted role. The package does not configure or detect PgBouncer automatically.

`RlsContext::transaction()` and `transactionFor()` require exactly the complete `rls_settings` map; use an empty string for a deliberately absent claim only when the policy treats it as denied. The scope begins before any claim read or write, rejects nonempty residual claims (including the ownership marker), rejects a backend whose role/row_security/temp/search_path state differs from the declared baseline, uses transaction-local GUC only, and completes without session cleanup. Ordinary SQL or transaction entry outside an explicit RLS scope is rejected by the guarded Laravel connection. Session setters and session cleanup are rejected, including inside the scope. Nested Laravel savepoints inside the managed transaction remain allowed. Materialize results before returning; raw PDO/SQL, deferred queries, connection switching and session state changes remain caller violations. Do not rely on the package as an SQL sandbox.

Use unnamed parameterized statements (as above) or separately verify driver/proxy prepared statement compatibility. The repository CI runs `composer test:pgbouncer` against a dedicated disposable one-backend pool to exercise backend reuse, rollback and dirty-pool rejection. Repeat the acceptance test against the exact PgBouncer/PostgreSQL versions and configuration intended for deployment; a passing CI pool test is not a blanket production compatibility guarantee. Statement pooling is not supported. Marketplace Operator AI still uses its direct, session-affine connection and must not enable this mode without refactoring its session-based authorization flows.

# RLS release verification

The package remains an unpublished 0.1.0 candidate. Code and configured CI are not evidence of a passing release. Do not tag/publish based on this document alone.

## Package checks

Use PHP 8.4 with Composer 2, PDO PostgreSQL and PHPUnit's required extensions. Install dependencies in the standalone package root; PHPStan is a development-only dependency and does not become a runtime dependency of consuming applications. The initial PHPStan level is 5, with no error-ignore baseline. Run it, fix all findings before acceptance and increase the level only with clean evidence. Larastan requires a Laravel application environment and is not included in this framework-component library; it can be evaluated separately for the consuming application.

```sh
composer install
composer validate --strict --no-check-publish
composer audit --locked
composer test:contracts
composer analyse
composer test
# Provision disposable restricted roles and DB as in README and CI, then:
composer test:pgsql
# Provision a disposable one-backend transaction pool as in CI and set RLS_TEST_POOL_DSN:
composer test:pgbouncer
# Or run all five test/analysis gates in order, failing on the first failure:
composer verify
composer benchmark -- 30 > benchmark.json
```

The native benchmark uses two independent nonpersistent connections to the same disposable `rls_test_*` DB. It verifies database and login identity, compares ordinary Laravel transaction-local GUC, guarded Laravel transaction-local GUC and fully managed RLS scope. When RLS_TEST_POOL_DSN is provided, it additionally measures the transaction-only path through the dedicated test pool. It uses 0/1/10 synthetic setting reads, warm-ups, rotating execution order, and reports minimum, median and p95 nanoseconds over 10–200 samples. No DDL, customer records or external operations. A completed run does not prove real-table performance or concurrency, and does not compare against tpetry. Record actual production-like query plans, indexes, workloads, latency and resource usage separately before deciding performance targets. No performance threshold is assumed.

## Application policy baseline

The full strict audit compares exact `pg_get_expr` rendering, command, mode, role set, policy inventory and the full protected-table inventory. Canonicalization sorts tables, policies and roles; predicates remain verbatim. It does not infer equivalent expressions, verify semantics or check policy-dependent function bodies. Canonical definitions must come from reviewed migration source and a matching clean PostgreSQL version/search path, not from accepting a potentially drifted deployment. Re-review on every policy or server rendering change.

From the Marketplace Operator AI root, with the documented Docker prerequisites and installed backend vendor dependencies:

```sh
make rls-policy-baseline FILE=/absolute/path/rls-policy-candidate.json
```

This mode uses the existing isolated acceptance topology, migrates a fresh synthetic database and exports via its restricted runtime role. It rejects an existing output path or the reviewed filename, and does not update the application config, database, or previous reviewed baseline. The source copy excludes prior baseline definitions for independent export. The result is only a candidate, even if structurally valid. The fixture does not seed customer data.

Review every policy against source migrations and every role/command/predicate against the intended authorization contract. Review the full 65-table inventory as well; catalog comparisons cannot detect tenant tables that were never protected. Only after independent review, commit the canonical JSON as `backend/config/rls-policy-baseline.json`. The config loader rejects incomplete, malformed or noncanonical content and enables strict mode automatically when the file exists. Missing file is still permitted during development but cannot pass the full strict release gate. Never copy a live database export directly into this location.

```sh
php backend/packages/laravel-postgres-rls/tools/policy-baseline.php check backend/config/postgres-rls.php backend/config/rls-policy-baseline.json
make rls-policy-audit
make test-outbox-postgres
make test-backend
```

For the installed application, `make artisan ARGS='postgres-rls:status --strict-policies --json --no-interaction'` must also pass with the reviewed definitions. Run without concurrent DDL and check every relevant schema and runtime/worker role. Audit the privileges of policy-dependent functions/views, partitions and other entry points separately. Do not treat successful catalog comparison as a substitute for cross-tenant read/write tests.

## Deployment boundary

The default design remains a session-affine, nonpersistent, unsplit writer. An explicit transaction-only mode has been implemented for dedicated PgBouncer transaction pools; native proxy acceptance is still required. The mode does not disable guards: it forbids session operations and checks the complete claim map and residual settings inside the transaction. Statement pooling remains unsupported. See README for deployment prerequisites; the consuming application remains session-affine.

## Release gate (all required)

- Real Composer resolution and reviewed dependency lock; advisory audit passes.
- PHPStan and all unit/standalone tests pass; no suppressed failures or skipped/incomplete suites.
- Native PostgreSQL owner/non-owner, FORCE RLS, cross-tenant CRUD, missing context, transaction replacement, reconnect, cleanup and repeated worker-use acceptance passes.
- Application strict catalog audit with independently reviewed reference definitions; actual HTTP and worker integration passes.
- Native performance measurement recorded; representative workload reviewed. No numerical target invented.
- Supported topology and security limitations documented; transaction-only candidate must pass the dedicated PgBouncer suite before support is advertised.
- Review exact source diff, test environment/version, logs and rollback instructions. Publication, tagging or licensing change require separate explicit authorization.

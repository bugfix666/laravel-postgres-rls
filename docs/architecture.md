# Package architecture — unpublished 0.1.0 candidate

The code is organized by responsibility, not by framework layer wrappers. The namespace root is `Bugfix666\LaravelPostgresRls`. Internal class moves are intentional breaking changes; there are no class aliases or duplicated old implementations.

```text
src/
├── Context/
│   ├── RlsContext.php
│   ├── RlsContextContract.php
│   ├── Identity.php
│   ├── IdentityResolver.php
│   └── IdentityResolverContract.php
├── Connection/
│   ├── GuardedPostgresConnection.php
│   ├── ConnectionGuard.php
│   ├── ScopeState.php
│   └── PoolingMode.php
├── Transaction/
│   ├── TransactionGuard.php
│   └── TransactionMarker.php
├── Schema/
│   ├── PolicySql.php
│   ├── PolicyCommand.php
│   ├── PolicyMode.php
│   └── SqlNames.php
├── Security/
│   ├── RlsStatus.php
│   ├── PolicyInspector.php
│   ├── PolicyDefinition.php
│   └── PolicyBaseline.php
├── Integration/
│   ├── LaravelContext.php
│   ├── QueueMiddleware.php
│   ├── BlueprintIntegration.php
│   └── RlsBlueprint.php
├── Console/CheckRlsStatusCommand.php
├── RlsSchema.php
└── RlsServiceProvider.php
```

`RlsSchema` is the actual direct migration executor, not a legacy adapter. It intentionally retains its root name because the consuming project has immutable historical migrations that call it. DDL construction is in `Schema/PolicySql.php` and is shared by the direct and Blueprint paths. Existing migration bytes, predicates and role grants are unchanged.

## Runtime responsibility

- `RlsContext` validates/sets/clears GUCs and coordinates an explicitly authorized scope. It does not own the active-connection registry or Laravel callback depth state.
- `ConnectionGuard` owns weakly keyed connection/PDO scope state and physical routing/reconnect checks. `ScopeState` holds the immutable writer and declared names, the current marker and completion/failure state. Always release it after scope unwinding.
- `TransactionGuard` owns managed begin/commit/rollback, leaked-depth cleanup, marker lifecycle and ordinary Laravel transaction callback checks. `GuardedPostgresConnection` integrates these boundaries into Laravel query/transaction/routing methods. `TransactionMarker` performs the transaction-local probe.
- `Identity` validates and detaches scalar settings, is immutable and refuses serialization. `IdentityResolverContract` is implemented by application-owned authorization; the convenience resolver is a typed callback, with no cache, ambient identity or fallback.
- `PoolingMode` represents the explicit deployment mode. Transaction-only mode remains opt-in and pending native PgBouncer acceptance.

## Security and schema

`RlsStatus` checks role privileges, protected-table coverage and configuration. `PolicyInspector` owns catalog-policy reading and exact comparison. `PolicyDefinition` and `PolicyBaseline` own canonical definitions and reviewed-reference validation. Do not infer semantic equivalence from matching catalog strings.

`PolicySql` validates names, casts, roles and command/predicate combinations and emits DDL. SQL predicates are trusted migration source. `RlsSchema` executes this SQL; `RlsBlueprint` appends the same SQL to a native schema build and wraps an RLS-containing build in one transaction. The per-builder resolver avoids global macros, and Laravel pretend mode stays read-only.

## Optional framework integrations

`LaravelContext` propagates only a non-secret reference, not claims. `QueueMiddleware` takes a job-specific reference, clears ambient state, resolves the application-authorized identity afresh, executes short DB-only work in the guarded scope, and clears state again. No automatic middleware registration. The application must enforce job ownership, current permission and resource scope; hidden context is not authority. Full Laravel provides the Log/Queue components; standalone development dependencies make the integrations available for native tests and PHPStan. No extra production dependencies were added.

The existing Marketplace Operator AI authorization adapters and network/queue workflows retain their ownership boundaries. Only imports, discovery probes and the shared PostgreSQL schema builder integration change; no automatic conversion to the new short-job middleware, no new RLS policies and no change of database topology. Do not install a different PostgreSQL or Blueprint resolver over the package without explicit integration review.

## Acceptance

The standalone contract checks cover decomposition and API invariants with doubles, not native Laravel behavior. The native unit suite covers actual Laravel Context and Blueprint compilation; the PostgreSQL suite additionally covers atomic native Blueprint DDL, real restricted tenant isolation and repeated job reauthorization. Native queue broker/Horizon execution, PostgreSQL, PgBouncer, static analysis and measured performance remain required before release. See `release-verification.md`.

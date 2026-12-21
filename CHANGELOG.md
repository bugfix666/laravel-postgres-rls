# Changelog

## 0.1.0 — unpublished candidate, full-package security review

- Resolve PHPStan findings without ignored-error baselines or reduced analysis strictness; use the actual Laravel `Fluent` and application configuration APIs.
- Preserve live-writer validation for broken connection doubles; replace unused event mocks with stubs so PHPUnit notices remain fatal without producing false positives.
- Apply Laravel table prefixes consistently across Blueprint DDL, direct schema helpers and catalog audit; reject invalid logical identifiers before prefixing.
- Harden runtime catalog checks for `PUBLIC` grants, all non-system schema CREATE privileges, database TEMPORARY, column-level REFERENCES and PostgreSQL 17+ MAINTAIN. Keep catalog policy normalization aligned with PostgreSQL's implicit predicate rules.
- Execute identity GUC writes directly on the pinned PDO to keep authorization claims out of Laravel query events and logs; validate role, row-security, temporary-schema and transaction ownership state at guarded boundaries.
- Require and enforce an exact `rls_search_path` contract for transaction pooling, detecting backend search-path contamination between PgBouncer clients.
- Add standalone and native regression coverage for schema prefixes, role grants, pooled backend contamination and query-boundary failures. Native PHPUnit/PostgreSQL/PgBouncer acceptance remains required before release.

## 0.1.0 — unpublished candidate, acceptance regression fix

- Reject local setting writes when Laravel reports an active transaction without a live physical writer. Explicitly initialize transaction depth in the persistent/disconnected unit fixtures; verify no SQL or callback execution. Add missing-writer and mismatched-transaction regressions. Native acceptance must be rerun.

## 0.1.0 — unpublished candidate, architecture completion

- Split connection registry, transaction ownership and callback recovery from `RlsContext`; move classes into responsibility-specific namespaces.
- Add immutable non-serializable `Identity`, explicit resolver contract and optional Laravel Context/Queue integration with per-job reauthorization.
- Extract `PolicyInspector` and shared policy SQL compilation; install a native atomic RLS Blueprint through the guarded builder.
- Preserve the actual migration executor root name to keep historical migrations immutable. No legacy aliases. Update all current imports and package discovery probes.
- Add standalone, native Laravel and PostgreSQL integration tests. Native release acceptance is still required.

## 0.1.0 — unpublished candidate, transaction-only pooling

- Add explicit connection-level transaction-only mode, complete claim validation, residual GUC detection, no session cleanup and guarded query/transaction entry. Add separate native single-backend PgBouncer suite and CI provisioning. Native acceptance remains pending; application topology unchanged.

## 0.1.0 — unpublished candidate, release verification tooling

- Add canonical reviewed policy baseline validation and standalone CLI tooling; reject incomplete inventories and noncanonical reviewed JSON. The app enables full strict checks when a reviewed baseline is installed.
- Add PHPStan as a development-only dependency and explicit verification commands. CI requires static analysis, advisory audit and non-skipped tests; attach native scope overhead measurements.
- No fabricated baseline, resolved lock or measured performance results. PostgreSQL integration, static-analysis execution and release acceptance remain open. Session-affine deployment only; PgBouncer transaction/statement pooling remains unsupported.

## 0.1.0 — unpublished candidate, execution boundary hardening

- Require the guarded Laravel PostgreSQL resolver for context operations; reject competing resolver, separate direct/read PDOs, managed reconnect and routing replacement.
- Detect transaction replacement through a transaction-local token in both managed RLS and normal Laravel transaction callbacks. Block premature completion, and make boundary failures sticky.
- Reject unscoped session setters and session scopes entered inside a transaction. Expose `transactionFor` through the context contract.
- Compare the complete schema RLS inventory in full strict CLI audits; add contract doubles and native regression scenarios.
- Breaking internal preconditions are intentional; update the consuming application acceptance fixtures. Native integration, reviewed policy baselines and performance verification remain required.

## 0.1.0 — unpublished candidate, policy audit revision

- Add opt-in exact policy-definition audit and strict missing-baseline gate, comparing command, mode, roles and both canonical predicates. Retain the legacy inventory API.
- Add raw JSON CLI report, reviewed-reference export SQL, `ALTER POLICY` helper and explicit per-call `transactionFor()` resolver; bind `RlsStatus` in the container.
- Add native drift and resolver integration scenarios plus dependency-free contract checks. Real PostgreSQL/PHPUnit acceptance is still required.

## 0.1.0 — unpublished candidate, hardened revision

- Preserve namespace, existing single-setting API, explicit policy commands/modes and consuming application's domain adapters.
- Add batch `setManyLocal()` / `setManySession()` with whole-map validation and one parameterized statement.
- Guard declared setting names across instances, overlapping scopes on connection/PDO, writer changes, split/persistent scope connections, transaction state and rollback progress.
- Reject misleading successful results from callbacks that leave open transactions; verify owned transaction depth before commit. Manual commit and external SQL side effects remain caller violations, not reversible by the package.
- Make paired ENABLE/FORCE and disable DDL atomic; retain atomic tenant policy creation.
- Add neutral publishable config, configurable named connection and `RlsContextContract` DI alias.
- Add `RlsStatus` catalog audit and `postgres-rls:status` Artisan command with role/membership, grants, FORCE, applicable-policy and exact policy-name inventory checks. No claim of predicate correctness.
- Add unit/real PostgreSQL regression scenarios, standalone CI configuration, full README with Mermaid diagrams, role and security-model guides.

Actual Composer resolution, dependency installation, PHPUnit and real PostgreSQL execution are required before tagging a release. No public publication or license change.

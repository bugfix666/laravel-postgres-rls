# Security model and operational limits

## Assets and trust boundaries

The package transports already authorized actor/tenant identifiers into PostgreSQL custom settings and provides policy DDL. It does not establish identity, authorization, membership, isolation of caches/jobs, or a trusted tenant resolver. Every GUC name, SQL predicate, role name and table identifier must originate from reviewed code/configuration. GUC values may contain sensitive authorization tokens; never log bindings or send database exception details to clients.

| Threat / failure | Mitigation | Residual risk |
| --- | --- | --- |
| Missing/empty GUC | `NULLIF(pg_catalog.current_setting(..., true), '')` tenant policy denies rows | Other permissive policies may intentionally allow rows; actual predicates require review |
| Injection into values | Bound SQL parameters; names/casts validated | Arbitrary SQL execution under the role still permits setting custom GUCs |
| Stale context on reused worker | Managed scope begins at depth zero; session setters require a managed session scope outside transactions; clear declared names and rollback leaks | Raw SQL, omitted names and external pool reset remain outside the guarantee |
| Overlapping scope | WeakMap guard on Laravel connection and resolved PDO | No global locking or concurrent coroutine-safe execution; do not share scoped connection |
| Reconnect / PDO change | Guarded Laravel connection checks writer before execution including retry, denies reconnect and non-null PDO replacement during managed scopes and transaction callbacks, rejects separate read/direct PDOs | Arbitrary raw PDO, different connection objects created by trusted code, direct manager purge and proxy backend multiplexing are outside the guarantee; never switch connections inside callbacks |
| Manual transaction completion | Deny premature Laravel commit/rollback; verify transaction-local random marker at query and successful callback boundaries including normal Laravel transaction callbacks | Raw SQL/driver COMMIT can already have committed data. Marker detects replacement but cannot undo it or defend against deliberately forged marker SQL |
| Runtime owner / privileged role | FORCE, distinct least-privilege runtime, conservative catalog checks for role memberships, PUBLIC grants, database/schema privileges and non-RLS table privileges | Admin/BYPASSRLS can bypass, owner can alter DDL; role grants/functions must be reviewed separately |
| Accidental policy drift | Exact policy-name inventory plus reviewed command/mode/roles/USING/WITH CHECK checks and strict coverage; full strict CLI also checks complete RLS table inventory | Non-strict inventory misses same-name drift. Canonical text checks do not prove semantic equivalence, function dependencies, grants or isolation; intended but never protected tables still require source review and real non-owner tests |
| Cross-tenant insert/update | Explicit `WITH CHECK` plus `USING` | Additional permissive policies or unsafe privileges may broaden access |
| FK/unique side channels | Application authorization, tenant-aware unique/FK constraints and safe error mapping | Referential integrity checks can bypass RLS; RLS alone does not eliminate existence or timing side channels |

## Transaction / session boundaries

`setManyLocal()` and `setManySession()` validate every value before sending a single PostgreSQL statement. An active Laravel transaction with a missing physical writer PDO is rejected before resolving another connection or executing a local setting; a writer whose native transaction state disagrees with Laravel is rejected as well. Cleanup validates that boundary before changing any setting. `clear()` validates every name and writes empty settings, also overriding local values if a transaction is active. PostgreSQL custom settings may remain registered with an empty value after reset; use `NULLIF`, not a bare `pg_catalog.current_setting(...) IS NULL` test.

`runIsolatedSession()` requires depth zero; starting a session scope inside an existing transaction is rejected, including test fixtures. Session-level setters require this scope and depth zero. If a scope returns with leaked transactions, it rolls them back and fails. An already committed write may remain durable after cleanup failure. Never automatically repeat a non-idempotent operation after an exception. Bare manual transaction setters remain a low-level facility; prefer the guarded transaction callback APIs.

`RlsContext::transaction()` owns an outer transaction. It will not silently nest or retry a callback. `GuardedPostgresConnection::transaction()` protects normal Laravel callbacks too, while the caller remains responsible for authorization and explicitly requested retry safety. For a nested use case, the caller owns the transaction and explicitly sets local values. Do not open manual SQL transactions, manually close/reopen the helper's transaction, change connection or role, or execute a deferred query after scope exit.

Physical session affinity is a deployment contract. The PDO identity and local ownership-marker checks are not a proof of backend identity through a proxy between independent transactions. The guard adds a marker SQL round trip before queries in guarded transactions; its performance has not been measured. Use one non-persistent writer, no read replicas or split connections, no statement pooling (transaction-only candidate requires separate acceptance), and no shared concurrent requests on a connection. After a scope/connection failure abort work, dispose the connection, and let the application's recovery strategy decide whether retry is safe. Manual transaction-local setters and explicit cleanup outside managed scopes remain low-level operations and do not provide managed callback ownership/cleanup guarantees.

## Verification

The CLI is a read-only catalog audit under the supplied runtime role, not a tenant authorization test. Audit all relevant schemas, runtime/worker roles, privileges, views/functions, partition direct access, and policy definitions. Test authorization under the actual non-owner runtime using two tenants and missing context, read/write/rollback/exception flows and worker reuse. See README and the integration suite. No release or performance claims should be made solely from unit tests or catalog metadata.

Reviewed policy baselines and native verification are documented in [release verification](release-verification.md). A structurally valid candidate is not an approved policy contract. Do not automatically refresh expected definitions from the database under audit. Static analysis and microbenchmark tooling do not establish native integration success until executed with the actual dependencies and server.

The opt-in transaction-only connection rejects session helpers, incomplete declared claim sets, residual claims, contaminated role/row-security/temp/search_path state and guarded Laravel queries outside explicit scopes. This mode avoids all package-issued session cleanup before or after a transaction. It requires a dedicated clean pool, reviewed role defaults and native proxy verification. It cannot safely sanitize a contaminated shared backend; stop traffic and reset the pool using operational procedures if residual claims are detected. See README.

## Identity and optional Laravel integration

An `Identity` is a validated value object, not proof of authorization. It is not serializable; hidden Laravel Context contains only a bounded opaque reference. Hidden means excluded from ordinary log context, not encrypted. Queue middleware never derives claims from ambient context, always resolves the explicitly supplied reference through the application's resolver, and clears that key after execution. Authorization must check the job's actor, resource, membership and permission afresh. A missing resolver is an error. Use this middleware only for short DB-only jobs; it deliberately does not solve external side-effect idempotency, job leases, publication or worker restart recovery.

The RLS Blueprint extension shares the reviewed SQL compiler with direct migration calls and builds native and RLS DDL in one transaction. A successful declaration or compilation is not evidence that the actual policy enforces tenant isolation. Native migration rollback and restricted-role tests are mandatory.

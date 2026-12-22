# PostgreSQL role separation and disposable test database

RLS policies do not replace privileges. Run migrations with an owner/migrator and application requests with a distinct runtime role. These SQL examples are illustrative, must be reviewed against the deployment's role design, and are not executed by the package. Never run destructive role/schema commands on a shared database as part of package installation.

## Application provisioning (new, dedicated database only)

As a database administrator, choose role/database names and provision passwords through a secret manager or interactive secure mechanism. Do not commit credentials.

```sql
CREATE ROLE app_migrator LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
CREATE ROLE app_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
CREATE DATABASE example OWNER app_migrator;
```

Connect to `example` as an administrator. The following assumes a new dedicated DB, not a database with existing users relying on PUBLIC privileges:

```sql
REVOKE CREATE ON DATABASE example FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE example FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE example TO app_runtime;
GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT USAGE, CREATE ON SCHEMA public TO app_migrator;
```

Run migrations as `app_migrator`. Within a migration grant the exact runtime operations on each table after policy creation. For sequences used by inserts, grant only the needed sequence rights separately. Review default privileges, PUBLIC grants, role memberships, ownership and any security-definer functions or views. Do not grant the runtime role membership in the migrator or admin role. `NOINHERIT` alone does not prevent `SET ROLE` to a granted role. The package audit intentionally treats reachable memberships conservatively. The runtime role must not have `TEMPORARY` on the database (including through `PUBLIC`): a temp schema is searched before ordinary schemas and can shadow unqualified table names. The package checks this before and during managed RLS scopes.

If workers need different data access (e.g. an outbox), create separate least-privilege worker credentials and reviewed operation-specific policies. Never give a generic worker `BYPASSRLS`. Run the runtime catalog audit against the relevant policy inventory for each role; the full application inventory may not be applicable to a restricted worker. Do not assume a PASS under the migrator proves runtime behavior.

## Integration-test provisioning (disposable PostgreSQL only)

Use a new local/CI PostgreSQL instance; do not reuse production or a shared database. As its administrator:

```sql
CREATE ROLE rls_test_owner LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
CREATE ROLE rls_test_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
CREATE ROLE rls_test_migration_guard NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
CREATE ROLE rls_test_unsafe_guard NOLOGIN NOSUPERUSER NOBYPASSRLS CREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
GRANT rls_test_migration_guard TO rls_test_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT rls_test_unsafe_guard TO rls_test_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
CREATE DATABASE rls_test_package OWNER rls_test_owner;
```

Connect to `rls_test_package` as its administrator:

```sql
REVOKE CREATE ON DATABASE rls_test_package FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE rls_test_package FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE rls_test_package TO rls_test_app;
GRANT USAGE ON SCHEMA public TO rls_test_app;
GRANT USAGE, CREATE ON SCHEMA public TO rls_test_owner;
```

Set synthetic passwords securely. Set the `RLS_TEST_*` environment variables from the README, including both migration role names, and run `composer test:pgsql`. The unsafe role exists only to verify rejection and must never be provisioned outside disposable tests. The test connects as both roles, verifies the actual database and role properties, and creates/drops only its randomly named test table. The CI workflow uses disposable synthetic credentials, not application secrets. Tear down the disposable instance after tests.

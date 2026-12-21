<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Integration;

use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use Bugfix666\LaravelPostgresRls\Schema\PolicySql;
use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Illuminate\Database\Schema\Blueprint;
use LogicException;
use RuntimeException;

/** Real Laravel Blueprint extension; RLS DDL is compiled after table/column DDL, not run in the declaration callback. */
final class RlsBlueprint extends Blueprint
{
    /** @var list<string> */
    private array $rlsStatements = [];

    public function enableRls(): void
    {
        array_push($this->rlsStatements, ...PolicySql::enable($this->rlsTable()));
    }

    public function disableRls(): void
    {
        array_push($this->rlsStatements, ...PolicySql::disable($this->rlsTable()));
    }

    /** @param list<string> $roles */
    public function createRlsPolicy(string $name, ?string $using = null, ?string $check = null, PolicyCommand $command = PolicyCommand::All, array $roles = [], PolicyMode $mode = PolicyMode::Permissive): void
    {
        $this->rlsStatements[] = PolicySql::create($this->rlsTable(), $name, $using, $check, $command, $roles, $mode);
    }

    public function protectTenant(string $name, string $column, string $setting, string $type = 'uuid'): void
    {
        $predicate = SqlNames::identifier($column).' = '.PolicySql::settingExpression($setting, $type);
        // Validate the entire declaration before adding any DDL.
        $policy = PolicySql::create($this->rlsTable(), $name, $predicate, $predicate);
        array_push($this->rlsStatements, ...[...PolicySql::enable($this->rlsTable()), $policy]);
    }

    /** @param list<string>|null $roles */
    public function alterRlsPolicy(string $name, ?string $using = null, ?string $check = null, ?array $roles = null): void
    {
        $this->rlsStatements[] = PolicySql::alter($this->rlsTable(), $name, $using, $check, $roles);
    }

    public function dropRlsPolicy(string $name): void
    {
        $this->rlsStatements[] = PolicySql::drop($this->rlsTable(), $name);
    }

    /** @return list<string> */
    public function toSql(): array
    {
        if ($this->rlsStatements !== []) {
            // Combining a rename/drop with policies targeting the original name is ambiguous.
            foreach ($this->getCommands() as $command) {
                if (in_array($command->get('name'), ['rename', 'drop', 'dropIfExists'], true)) {
                    throw new LogicException('RLS DDL cannot be combined with a table rename or drop.');
                }
            }
        }

        return [...parent::toSql(), ...$this->rlsStatements];
    }

    public function build(): void
    {
        if ($this->rlsStatements === [] || $this->connection->pretending()) {
            parent::build();

            return;
        }
        // Even manual Schema::create/table calls are atomic when they contain RLS DDL.
        // No RLS migration DDL is executed in a separate transaction.
        $this->connection->transaction(function (): void {
            foreach ($this->toSql() as $sql) {
                if (! $this->connection->statement($sql)) {
                    throw new RuntimeException('PostgreSQL Blueprint DDL did not complete successfully.');
                }
            }
        });
    }

    private function rlsTable(): string
    {
        if ($this->connection->getDriverName() !== 'pgsql') {
            throw new LogicException('RLS Blueprint requires PostgreSQL.');
        }
        $parts = explode('.', $this->getTable());
        if (count($parts) > 2) {
            throw new LogicException('Expected table or schema.table.');
        }
        $last = array_key_last($parts);
        $parts[$last] = $this->connection->getTablePrefix().$parts[$last];
        $table = implode('.', $parts);
        SqlNames::table($table);

        return $table;
    }
}

<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Schema;

enum PolicyMode: string
{
    case Permissive = 'PERMISSIVE';
    case Restrictive = 'RESTRICTIVE';
}

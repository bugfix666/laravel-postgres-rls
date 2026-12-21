<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Connection;

enum PoolingMode: string
{
    case Session = 'session';
    case Transaction = 'transaction';
}

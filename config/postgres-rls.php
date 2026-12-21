<?php

declare(strict_types=1);

return [
    // Null uses Laravel's default connection at resolution time.
    'connection' => null,
    'status' => [
        'schema' => 'public',
        // table => list of required policy names (empty list checks presence only).
        'tables' => [],
        // table => policy name => exact reviewed catalog definition (see README).
        'policy_definitions' => [],
        'strict_policies' => false,
    ],
];

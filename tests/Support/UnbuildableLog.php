<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\Support;

use Cake\Log\Engine\BaseLog;
use RuntimeException;
use Stringable;

/**
 * A log engine that cannot be built yet, like one that depends on a service the application configures after the
 * plugins bootstrap.
 */
class UnbuildableLog extends BaseLog
{
    /**
     * @param array<string, mixed> $config Configuration.
     */
    public function __construct(array $config = [])
    {
        throw new RuntimeException('This log engine was built during bootstrap.');
    }

    public function log($level, Stringable|string $message, array $context = []): void
    {
    }
}

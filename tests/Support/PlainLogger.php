<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\Support;

use Psr\Log\AbstractLogger;
use Stringable;

/**
 * A PSR-3 logger that is not a Cake engine, as Monolog is: CakePHP 4 hands it every message, whatever its scopes.
 */
final class PlainLogger extends AbstractLogger
{
    /**
     * @var list<string>
     */
    public array $lines = [];

    public function log($level, Stringable|string $message, array $context = []): void
    {
        $this->lines[] = (string)$message;
    }
}

<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\Support;

use Cake\Console\TestSuite\ConsoleIntegrationTestTrait;

/**
 * Console tests as CakePHP 5 runs them: through the command runner, and each exec() with empty output. CakePHP 4
 * uses the old shell dispatcher unless asked, and adds the output of every exec() of a test to the one before.
 */
trait ConsoleTestTrait
{
    use ConsoleIntegrationTestTrait {
        exec as private execAfterTheLast;
    }

    /**
     * @param string $command The command.
     * @param array<string> $input Answers to its questions.
     * @return void
     */
    public function exec(string $command, array $input = []): void
    {
        $this->cleanupConsoleTrait();
        $this->useCommandRunner();
        $this->execAfterTheLast($command, $input);
    }
}

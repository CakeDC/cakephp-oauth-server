<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Command;

use Cake\Command\Command;
use Cake\Console\Arguments;
use Cake\Console\ConsoleIo;
use Cake\Console\ConsoleOptionParser;
use CakeDC\OAuth\Server\Exception\ClientNotEditableException;
use CakeDC\OAuthServer\OAuthServer;

/**
 * `bin/cake oauth client secret <client_id>`: gives a confidential client a new secret.
 */
class OAuthClientSecretCommand extends Command
{
    /**
     * @inheritDoc
     */
    public static function defaultName(): string
    {
        return 'oauth client secret';
    }

    /**
     * @inheritDoc
     */
    protected function buildOptionParser(ConsoleOptionParser $parser): ConsoleOptionParser
    {
        return $parser
            ->setDescription(
                'Replaces the secret of a confidential client registered by hand. '
                . 'The new secret is shown once and the old one stops working.',
            )
            ->addArgument('client_id', ['help' => 'The client id.', 'required' => true]);
    }

    /**
     * @inheritDoc
     */
    public function execute(Arguments $args, ConsoleIo $io): int
    {
        $server = OAuthServer::server();
        $client = $server->storage()->findClientByClientId((string)$args->getArgument('client_id'));
        if ($client === null) {
            $io->error('No client with that id.');

            return static::CODE_ERROR;
        }
        try {
            $result = $server->clientRegistrar()->regenerateSecret($client);
        } catch (ClientNotEditableException $e) {
            $io->error($e->getMessage());

            return static::CODE_ERROR;
        }
        $io->out('client_id: ' . $result['client']->clientId);
        $io->out('client_secret: ' . $result['secret']);
        $io->warning('Store it now: it is not shown again.');

        return static::CODE_SUCCESS;
    }
}

<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Command;

use Cake\Command\Command;
use Cake\Console\Arguments;
use Cake\Console\ConsoleIo;
use Cake\Console\ConsoleOptionParser;
use CakeDC\OAuth\Server\Client\GrantType;
use CakeDC\OAuth\Server\Exception\ClientNotEditableException;
use CakeDC\OAuth\Server\Exception\InvalidClientException;
use CakeDC\OAuthServer\OAuthServer;

/**
 * `bin/cake oauth client edit <client_id>`: changes a client registered by hand.
 *
 * An unknown id always fails, with or without options. The redirect URIs of a client without the authorization code
 * grant cannot be changed, as on the admin pages.
 */
class OAuthClientEditCommand extends Command
{
    /**
     * @inheritDoc
     */
    public static function defaultName(): string
    {
        return 'oauth client edit';
    }

    /**
     * @inheritDoc
     */
    protected function buildOptionParser(ConsoleOptionParser $parser): ConsoleOptionParser
    {
        return $parser
            ->setDescription(
                'Changes a client registered by hand. What you do not pass keeps its stored value.',
            )
            ->addArgument('client_id', ['help' => 'The client id.', 'required' => true])
            ->addOption('name', ['help' => 'The new display name.'])
            ->addOption('redirect-uri', [
                'help' => 'A redirect URI; replaces the whole list (repeat for more).',
                'multiple' => true,
            ])
            ->addOption('add-redirect-uri', [
                'help' => 'A redirect URI to add to the list (repeat for more).',
                'multiple' => true,
            ])
            ->addOption('remove-redirect-uri', [
                'help' => 'A redirect URI to take out of the list (repeat for more).',
                'multiple' => true,
            ])
            ->addOption('scope', [
                'help' => 'An allowed scope; replaces the list (repeat for more).',
                'multiple' => true,
            ])
            ->addOption('any-scope', ['help' => 'Allow any scope.', 'boolean' => true])
            ->addOption('introspection', ['help' => 'Allow the client to introspect tokens.', 'boolean' => true])
            ->addOption('no-introspection', [
                'help' => 'Stop the client from introspecting tokens.',
                'boolean' => true,
            ]);
    }

    /**
     * @inheritDoc
     */
    public function execute(Arguments $args, ConsoleIo $io): int
    {
        // Multiple options are read from the full list: Cake 5.4's getOption() throws for them.
        $options = $args->getOptions();
        $name = $options['name'] ?? null;
        $replace = array_key_exists('redirect-uri', $options) ? self::strings($options['redirect-uri']) : null;
        $add = self::strings($options['add-redirect-uri'] ?? []);
        $remove = self::strings($options['remove-redirect-uri'] ?? []);
        $scopes = array_key_exists('scope', $options) ? self::strings($options['scope']) : null;
        $anyScope = (bool)($options['any-scope'] ?? false);
        $introspection = (bool)($options['introspection'] ?? false);
        $noIntrospection = (bool)($options['no-introspection'] ?? false);

        // First, so an unknown id fails whatever else was passed.
        $server = OAuthServer::server();
        $client = $server->storage()->findClientByClientId((string)$args->getArgument('client_id'));
        if ($client === null) {
            $io->error('No client with that id.');

            return static::CODE_ERROR;
        }
        if ($scopes !== null && $anyScope) {
            $io->error('Use either --scope or --any-scope, not both.');

            return static::CODE_ERROR;
        }
        if ($introspection && $noIntrospection) {
            $io->error('Use either --introspection or --no-introspection, not both.');

            return static::CODE_ERROR;
        }
        if (
            $name === null && $replace === null && $add === [] && $remove === []
            && $scopes === null && !$anyScope && !$introspection && !$noIntrospection
        ) {
            $io->out('Nothing changed: pass at least one option to edit the client.');

            return static::CODE_SUCCESS;
        }
        // The admin pages offer no redirect URIs for such a client and keep the stored ones: so does the console.
        if (
            ($replace !== null || $add !== [] || $remove !== [])
            && !$client->allowsGrant(GrantType::AUTHORIZATION_CODE)
        ) {
            $io->error(
                'This client does not use the authorization code grant, so its redirect URIs cannot be changed.',
            );

            return static::CODE_ERROR;
        }

        $uris = $replace ?? $client->redirectUris;
        foreach ($add as $uri) {
            if (!in_array($uri, $uris, true)) {
                $uris[] = $uri;
            }
        }
        foreach ($remove as $uri) {
            if (!in_array($uri, $uris, true)) {
                $io->error(sprintf('The redirect URI %s is not on the client, so it cannot be removed.', $uri));

                return static::CODE_ERROR;
            }
            $uris = array_values(array_filter($uris, fn(string $existing): bool => $existing !== $uri));
        }
        $newScopes = $anyScope ? null : ($scopes ?? $client->scopes);
        $newIntrospection = $introspection ? true : ($noIntrospection ? false : $client->allowIntrospection);

        try {
            $updated = $server->clientRegistrar()->update(
                $client,
                is_string($name) ? $name : $client->name,
                $uris,
                $newScopes,
                $newIntrospection,
            );
        } catch (InvalidClientException $e) {
            $io->error($e->getMessage() . ($e->redirectUri !== null ? ' (redirect URI: ' . $e->redirectUri . ')' : ''));

            return static::CODE_ERROR;
        } catch (ClientNotEditableException $e) {
            $io->error($e->getMessage());

            return static::CODE_ERROR;
        }

        $io->out('client_id: ' . $updated->clientId);
        $io->out('name: ' . $updated->name);
        $io->out('redirect_uris: ' . implode(' ', $updated->redirectUris));
        $io->out('scopes: ' . ($updated->scopes === null ? '(any)' : implode(' ', $updated->scopes)));
        $io->out('introspection: ' . ($updated->allowIntrospection ? 'yes' : 'no'));

        return static::CODE_SUCCESS;
    }

    /**
     * A list of strings from an option value.
     *
     * @param mixed $value The option value.
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return array_values(array_map('strval', array_filter((array)$value, 'is_scalar')));
    }
}

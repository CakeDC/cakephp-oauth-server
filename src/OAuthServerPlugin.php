<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer;

use Cake\Console\CommandCollection;
use Cake\Core\App;
use Cake\Core\BasePlugin;
use Cake\Core\ContainerInterface;
use Cake\Core\Plugin;
use Cake\Core\PluginApplicationInterface;
use Cake\Log\Engine\BaseLog;
use Cake\Log\Engine\FileLog;
use Cake\Log\Log;
use Cake\Routing\Exception\DuplicateNamedRouteException;
use Cake\Routing\RouteBuilder;
use CakeDC\OAuth\Server\AuthorizationServer;
use CakeDC\OAuthServer\Command\OAuthCheckCommand;
use CakeDC\OAuthServer\Command\OAuthClientAddCommand;
use CakeDC\OAuthServer\Command\OAuthClientEditCommand;
use CakeDC\OAuthServer\Command\OAuthClientListCommand;
use CakeDC\OAuthServer\Command\OAuthClientRevokeCommand;
use CakeDC\OAuthServer\Command\OAuthClientSecretCommand;
use CakeDC\OAuthServer\Command\OAuthPruneCommand;
use CakeDC\OAuthServer\Command\OAuthTokenRevokeCommand;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\I18n\PluginMessagesLoader;
use CakeDC\OAuthServer\Integration\UsersIntegration;
use Closure;
use ReflectionClass;

/**
 * An OAuth 2.1 authorization server for CakePHP applications.
 */
class OAuthServerPlugin extends BasePlugin
{
    /**
     * @inheritDoc
     */
    public function bootstrap(PluginApplicationInterface $app): void
    {
        parent::bootstrap($app);
        $this->registerLogEngine();
        PluginMessagesLoader::register();
        if (Plugin::isLoaded('CakeDC/Users')) {
            // Never throws: an invalid setting makes the authenticator it registers refuse this server's tokens.
            UsersIntegration::apply();
        }
    }

    /**
     * Adds an `oauth` log file unless an engine already receives the `oauth` scope (listed or catch-all)
     * or `oauth` is taken. The skeleton's debug and error engines have `'scopes' => false`, so they do not
     * receive scoped messages.
     *
     * The scopes are read from each engine's configuration, without building it: CakePHP builds engines on
     * their first message, and one that depends on something the application configures later must not fail here.
     *
     * @return void
     */
    private function registerLogEngine(): void
    {
        if (Log::getConfig('oauth') !== null) {
            return;
        }
        foreach (Log::configured() as $name) {
            $config = Log::getConfig($name);
            $scopes = is_array($config) ? self::configuredScopes($config) : null;
            // An empty list is the catch-all (BaseLog default): it receives every scope.
            if ($scopes === [] || is_array($scopes) && in_array('oauth', $scopes, true)) {
                return;
            }
        }
        Log::setConfig('oauth', [
            'className' => FileLog::class,
            'path' => LOGS,
            'file' => 'oauth',
            'scopes' => ['oauth'],
        ]);
    }

    /**
     * The scopes an engine receives according to its configuration, as CakePHP 4 decides it: the configured
     * `scopes`, else the default of its class; the engine's own answer when the configuration holds a built engine.
     * `[]` is every message: what `null` and a logger that is not a Cake engine mean too. Null for no scoped
     * messages (`false`) or an engine whose scopes cannot be told without building it.
     *
     * @param array<string, mixed> $config The engine's configuration, as Log::getConfig() returns it.
     * @return list<string>|null
     */
    private static function configuredScopes(array $config): ?array
    {
        $class = $config['className'] ?? null;
        if ($class instanceof Closure) {
            return null;
        }
        if (is_object($class)) {
            $scopes = $class instanceof BaseLog ? $class->scopes() : [];

            return is_array($scopes) ? array_values(array_map('strval', $scopes)) : null;
        }
        $resolved = is_string($class) ? App::className($class, 'Log/Engine', 'Log') : null;
        if ($resolved !== null && !is_a($resolved, BaseLog::class, true)) {
            return [];
        }
        if (!array_key_exists('scopes', $config)) {
            if ($resolved === null) {
                return null;
            }
            $defaults = (new ReflectionClass($resolved))->getDefaultProperties()['_defaultConfig'] ?? [];
            $config['scopes'] = is_array($defaults) ? $defaults['scopes'] ?? [] : [];
        }

        return $config['scopes'] === false ? null : array_values(array_map('strval', (array)$config['scopes']));
    }

    /**
     * Makes the server available to type-hinted controller actions and commands.
     *
     * @param \Cake\Core\ContainerInterface $container The container.
     * @return void
     */
    public function services(ContainerInterface $container): void
    {
        $container->addShared(AuthorizationServer::class, static fn(): AuthorizationServer => OAuthServer::server());
    }

    /**
     * Connects the metadata document and the endpoints, named `oauth.metadata`, `oauth.authorize`, `oauth.token`,
     * `oauth.register`, `oauth.revoke`, `oauth.introspect` and `oauth.connections`; with `OAuthServer.admin.enabled`,
     * also the client admin pages below `{prefix}/admin/clients`, named `oauth.admin.clients` and
     * `oauth.admin.clients.*` (each answers GET and POST; a client's pages take its internal id, a UUID).
     *
     * Never throws, on the web or the command line: with an invalid configuration the routes are connected where
     * the settings that can still be read put them (see PluginConfig::lenientRouting() and
     * PluginConfig::adminEnabled()), the endpoints answer 503 and log the reason, and the rest of the application
     * and `bin/cake` keep working. The paths do not depend on the secret, so a missing or weak `Security.salt`
     * changes nothing here.
     *
     * It can run any number of times in one process. A name that is taken, by an earlier run or by the application,
     * stays where it is, and the route is connected without one.
     *
     * @param \Cake\Routing\RouteBuilder $routes The builder.
     * @return void
     */
    public function routes(RouteBuilder $routes): void
    {
        $config = PluginConfig::fromConfigure();
        $routing = $config->lenientRouting();
        $paths = ['metadata' => $routing['metadata']];
        foreach (['authorize', 'token', 'register', 'revoke', 'introspect', 'connections'] as $action) {
            $paths[$action] = $routing['prefix'] . '/' . $action;
        }
        foreach ($paths as $action => $path) {
            $defaults = ['plugin' => 'CakeDC/OAuthServer', 'controller' => 'OAuth', 'action' => $action];
            self::connect($routes, $path, $defaults, ['_name' => 'oauth.' . $action]);
        }
        if (!$config->adminEnabled()) {
            return;
        }
        $admin = ['plugin' => 'CakeDC/OAuthServer', 'controller' => 'OAuthClients'];
        $clients = $routing['prefix'] . '/admin/clients';
        self::connect($routes, $clients, $admin + ['action' => 'index'], ['_name' => 'oauth.admin.clients']);
        foreach (['new' => 'add', 'credentials' => 'credentials'] as $path => $action) {
            self::connect(
                $routes,
                $clients . '/' . $path,
                $admin + ['action' => $action],
                ['_name' => 'oauth.admin.clients.' . $action],
            );
        }
        // A client's pages, by its internal id.
        $client = [
            'view' => '',
            'edit' => '/edit',
            'secret' => '/secret',
            'revoke' => '/revoke',
            'sessions' => '/sessions',
        ];
        foreach ($client as $action => $path) {
            self::connect(
                $routes,
                $clients . '/{id}' . $path,
                $admin + ['action' => $action],
                ['_name' => 'oauth.admin.clients.' . $action, 'pass' => ['id'], 'id' => RouteBuilder::UUID],
            );
        }
    }

    /**
     * Connects a route with its name, or without it when the name is taken.
     *
     * CakePHP 4 connects the routes of the plugins for every request and command of a test on top of those already
     * there, and refuses a name twice before it adds the route. The route is still connected, so it keeps matching.
     *
     * @param \Cake\Routing\RouteBuilder $routes The builder.
     * @param string $path The route's path.
     * @param array<string, mixed> $defaults Its defaults.
     * @param array<string, mixed> $options Its options, with its `_name`.
     * @return void
     */
    private static function connect(RouteBuilder $routes, string $path, array $defaults, array $options): void
    {
        try {
            $routes->connect($path, $defaults, $options);
        } catch (DuplicateNamedRouteException) { // @phpstan-ignore catch.neverThrown (connect() does not declare it)
            unset($options['_name']);
            $routes->connect($path, $defaults, $options);
        }
    }

    /**
     * Registers the `oauth` commands.
     *
     * @param \Cake\Console\CommandCollection $commands The collection.
     * @return \Cake\Console\CommandCollection
     */
    public function console(CommandCollection $commands): CommandCollection
    {
        return $commands
            ->add('oauth client add', OAuthClientAddCommand::class)
            ->add('oauth client edit', OAuthClientEditCommand::class)
            ->add('oauth client list', OAuthClientListCommand::class)
            ->add('oauth client revoke', OAuthClientRevokeCommand::class)
            ->add('oauth client secret', OAuthClientSecretCommand::class)
            ->add('oauth token revoke', OAuthTokenRevokeCommand::class)
            ->add('oauth prune', OAuthPruneCommand::class)
            ->add('oauth check', OAuthCheckCommand::class);
    }
}

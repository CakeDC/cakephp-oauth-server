<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Config;

use Cake\Core\Configure;
use Cake\Core\Exception\CakeException;
use Cake\Core\Plugin;
use Cake\Utility\Security;
use CakeDC\OAuth\Server\Config\ServerConfig;
use CakeDC\OAuth\Server\Resource\ResourceIdentifier;
use CakeDC\OAuthServer\Http\RequestPaths;
use CakeDC\OAuthServer\Identity\OrmUserProvider;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;

/**
 * The `OAuthServer` configuration: core settings for the server, plus the plugin's own.
 *
 * @internal
 */
final class PluginConfig
{
    /**
     * What the tables are called unless `OAuthServer.tablePrefix` says otherwise: `oauth_clients` and so on.
     */
    public const DEFAULT_TABLE_PREFIX = 'oauth_';

    private const PLUGIN_SECTIONS = [
        'userProvider' => ['className', 'table', 'finder', 'displayField', 'canAuthorize', 'scopes', 'forClient'],
        'login' => ['url', 'redirectParam', 'identityAttribute'],
        'consent' => ['layout'],
        'connections' => ['enabled', 'layout'],
        'admin' => ['enabled', 'canManage', 'layout'],
        'users' => ['resource'],
        'tokenPaths' => [],
        'csrfCookieName' => [],
        'tablePrefix' => [],
    ];

    /**
     * Settings 1.0.0 removed, with what replaces them. They never reach the core, so the routes and the paths keep
     * working, but the server is not built until they are gone.
     */
    private const REMOVED = [
        'services' => '"OAuthServer.services" was removed in 1.0.0: in tests, replace the clock, the metadata '
            . 'transport or the DNS resolver with OAuthTestTrait::oauthReplaceServices().',
    ];

    /**
     * Stands in for the parts of the configuration a lenient read does not need; never reaches a token.
     */
    private const PLACEHOLDER_ISSUER = 'http://localhost';

    private ?ServerConfig $serverConfig = null;

    private ?ServerConfig $pathConfig = null;

    /**
     * @param array<string, mixed> $settings The `OAuthServer` configuration.
     */
    public function __construct(#[SensitiveParameter] private readonly array $settings)
    {
    }

    /**
     * Reads `Configure::read('OAuthServer')`.
     *
     * @return self
     */
    public static function fromConfigure(): self
    {
        $settings = Configure::read('OAuthServer');

        return new self(is_array($settings) ? $settings : []);
    }

    /**
     * The core server settings, with the application's base URL as issuer and a secret derived from
     * the security salt unless configured.
     *
     * @return \CakeDC\OAuth\Server\Config\ServerConfig
     * @throws \InvalidArgumentException
     */
    public function serverConfig(): ServerConfig
    {
        return $this->serverConfig ??= $this->buildServerConfig(null);
    }

    /**
     * The core settings, with $secret or the configured or derived one.
     *
     * @param string|null $secret A fixed secret, or null for the configured one.
     * @return \CakeDC\OAuth\Server\Config\ServerConfig
     * @throws \InvalidArgumentException
     */
    private function buildServerConfig(#[SensitiveParameter] ?string $secret): ServerConfig
    {
        $core = array_diff_key($this->settings, self::PLUGIN_SECTIONS, self::REMOVED);
        $core['issuer'] = $this->configuredIssuer();
        if ($secret !== null) {
            $core['secret'] = $secret;
        } elseif (!isset($core['secret'])) {
            $core['secret'] = self::derivedSecret();
        }
        if (isset($core['rateLimit']) && is_array($core['rateLimit'])) {
            unset($core['rateLimit']['cache']);
        }
        $core['connections'] = (bool)($this->section('connections')['enabled'] ?? true);

        return ServerConfig::fromArray($core);
    }

    /**
     * The core settings with a fixed placeholder secret, for what does not depend on the secret: paths,
     * prefixes and resources. The core only exposes them on a ServerConfig; the placeholder is used for
     * reading them alone and never reaches a token or a signature.
     *
     * @return \CakeDC\OAuth\Server\Config\ServerConfig
     * @throws \InvalidArgumentException For an invalid issuer, route prefix or resource setting.
     */
    private function pathConfig(): ServerConfig
    {
        return $this->pathConfig ??= $this->buildServerConfig(str_repeat('x', 32));
    }

    /**
     * The route prefix and the metadata path, validated by the core without touching the secret.
     *
     * Routing must not depend on the secret, so a missing or weak `Security.salt` cannot break boot.
     *
     * @return array{prefix: string, metadata: string}
     * @throws \InvalidArgumentException For an invalid issuer, route prefix or resource setting.
     */
    public function routing(): array
    {
        $server = $this->pathConfig();

        return ['prefix' => $server->routePrefix, 'metadata' => $server->metadataPath()];
    }

    /**
     * The prefix of the tokens this server issues, validated without touching the secret.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    public function tokenPrefix(): string
    {
        return $this->pathConfig()->tokenPrefix;
    }

    /**
     * The canonical issuer, validated without touching the secret.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    public function issuer(): string
    {
        return $this->pathConfig()->issuer;
    }

    /**
     * Like routing(), but never throws, so no configuration can break the application or `bin/cake`.
     *
     * When the configuration is invalid the endpoints still get their routes, so their requests reach the plugin
     * and are answered with 503 (the reason goes to the `oauth` log) instead of 404, and `oauth check` reports it.
     * The route prefix and the issuer are then read on their own: each one is used when it is valid by itself,
     * else the prefix falls back to the core's default (`/oauth`) and the metadata document to the path of an
     * issuer without a path.
     *
     * @return array{prefix: string, metadata: string}
     */
    public function lenientRouting(): array
    {
        try {
            return $this->routing();
        } catch (Throwable) {
            // Fall back to what can be read on its own.
        }
        try {
            $prefix = $this->placement(self::PLACEHOLDER_ISSUER, $this->settings['routePrefix'] ?? null)->routePrefix;
        } catch (Throwable) {
            $prefix = $this->placement(self::PLACEHOLDER_ISSUER, null)->routePrefix;
        }
        try {
            $metadata = $this->placement($this->configuredIssuer(), null)->metadataPath();
        } catch (Throwable) {
            $metadata = $this->placement(self::PLACEHOLDER_ISSUER, null)->metadataPath();
        }

        return ['prefix' => $prefix, 'metadata' => $metadata];
    }

    /**
     * Core settings made of $issuer, $routePrefix and placeholders, for reading the core's view of those two
     * settings alone, or its defaults.
     *
     * @param string $issuer A canonical issuer.
     * @param mixed $routePrefix The route prefix setting, or null for the core's default.
     * @return \CakeDC\OAuth\Server\Config\ServerConfig
     * @throws \InvalidArgumentException When $routePrefix is invalid.
     */
    private function placement(string $issuer, mixed $routePrefix): ServerConfig
    {
        $settings = [
            'issuer' => $issuer,
            'secret' => str_repeat('x', 32),
            'resources' => [
                self::PLACEHOLDER_ISSUER . '/placeholder' => ['scopes' => ['placeholder' => 'Placeholder']],
            ],
        ];
        if ($routePrefix !== null) {
            $settings['routePrefix'] = $routePrefix;
        }

        return ServerConfig::fromArray($settings);
    }

    /**
     * The `tokenPrefix` setting as written, or the core's default when it is not set; null when it is not a
     * string. Nothing else is read or validated, so this server's tokens can be told apart from other bearer
     * tokens even when the rest of the configuration is broken.
     *
     * @return string|null
     */
    public function configuredTokenPrefix(): ?string
    {
        $prefix = $this->settings['tokenPrefix'] ?? null;
        if ($prefix === null) {
            return $this->placement(self::PLACEHOLDER_ISSUER, null)->tokenPrefix;
        }

        return is_string($prefix) ? $prefix : null;
    }

    /**
     * Validates the plugin settings the server itself does not read (`users`, `tokenPaths`, `csrfCookieName` and
     * `tablePrefix`), so an invalid one keeps the server from being built like any other invalid setting.
     *
     * @return void
     * @throws \InvalidArgumentException
     */
    public function validatePluginSettings(): void
    {
        foreach (self::REMOVED as $key => $message) {
            if (array_key_exists($key, $this->settings)) {
                throw new InvalidArgumentException($message);
            }
        }
        $this->usersResource();
        $this->csrfCookieName();
        $this->tablePrefix();
        $this->admin();
        if (isset($this->settings['tokenPaths'])) {
            $this->resourcePaths();
        }
    }

    /**
     * The issuer: `OAuthServer.issuer`, else `App.fullBaseUrl`, canonical and checked.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    private function configuredIssuer(): string
    {
        $configured = isset($this->settings['issuer']);

        return $this->checkedIssuer(
            $configured ? $this->settings['issuer'] : Configure::read('App.fullBaseUrl'),
            $configured,
        );
    }

    /**
     * The canonical issuer, or an error that names the setting to fix.
     *
     * @param mixed $issuer The raw issuer.
     * @param bool $configured Whether `OAuthServer.issuer` was set.
     * @return string
     * @throws \InvalidArgumentException
     */
    private function checkedIssuer(mixed $issuer, bool $configured): string
    {
        $raw = is_string($issuer) ? $issuer : '';
        try {
            $canonical = ResourceIdentifier::canonicalize($raw);
            if (parse_url($canonical, PHP_URL_QUERY) !== null) {
                throw new InvalidArgumentException('The issuer must not have a query.');
            }
            ResourceIdentifier::assertSecure($canonical, 'issuer');

            return $canonical;
        } catch (InvalidArgumentException $e) {
            throw $this->issuerError($e, $raw, $configured);
        }
    }

    /**
     * An error that names the setting to fix, without credentials.
     *
     * @param \InvalidArgumentException $previous The core's error.
     * @param string $raw The issuer as configured.
     * @param bool $configured Whether `OAuthServer.issuer` was set.
     * @return \InvalidArgumentException
     */
    private function issuerError(
        InvalidArgumentException $previous,
        string $raw,
        bool $configured,
    ): InvalidArgumentException {
        $safe = (string)preg_replace('#^([a-z][a-z0-9+.-]*://)[^/?\#]*@#i', '$1', $raw);
        $message = $safe === $raw ? $previous->getMessage() : str_replace($raw, $safe, $previous->getMessage());
        $setting = $configured ? 'OAuthServer.issuer' : 'App.fullBaseUrl (the default issuer)';

        return new InvalidArgumentException(
            sprintf(
                'The OAuth issuer is invalid: %s Fix %s; it must be an absolute https URL '
                . '(http is allowed on localhost only), or set OAuthServer.issuer.',
                $message,
                $setting,
            ),
            0,
            // The core's exception carries the raw issuer, so it is only chained when it has no credentials.
            $safe === $raw ? $previous : null,
        );
    }

    /**
     * The secret derived from the security salt.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    private static function derivedSecret(): string
    {
        try {
            $salt = Security::getSalt();
        } catch (CakeException) {
            $salt = '';
        }
        if (strlen($salt) < 32) {
            throw new InvalidArgumentException(
                'Security.salt is missing or shorter than 32 characters, so no safe OAuth secret can be derived '
                . 'from it. Set a real Security.salt or set OAuthServer.secret.',
            );
        }

        return hash('sha256', $salt . '|cakedc-oauth-server');
    }

    /**
     * How people are found.
     *
     * @return array{className: object|string, table: string, finder: string, displayField: string|null, canAuthorize: callable|null, scopes: callable|null, forClient: callable|null}
     */
    public function userProvider(): array
    {
        $section = $this->section('userProvider');
        $users = Plugin::isLoaded('CakeDC/Users');
        $table = $section['table'] ?? null;
        if ($table === null) {
            $configured = $users ? Configure::read('Users.table') : null;
            $usersTable = is_string($configured) && $configured !== '' ? $configured : 'CakeDC/Users.Users';
            $table = $users ? $usersTable : 'Users';
        }

        return [
            'className' => $section['className'] ?? OrmUserProvider::class,
            'table' => (string)$table,
            'finder' => (string)($section['finder'] ?? 'active'),
            'displayField' => isset($section['displayField'])
                ? (string)$section['displayField']
                : ($users ? 'username' : null),
            'canAuthorize' => self::callable($section, 'userProvider', 'canAuthorize'),
            'scopes' => self::callable($section, 'userProvider', 'scopes'),
            'forClient' => self::callable($section, 'userProvider', 'forClient'),
        ];
    }

    /**
     * Where anonymous people sign in.
     *
     * @return array{url: array<string, mixed>|string, redirectParam: string, identityAttribute: string}
     */
    public function login(): array
    {
        $section = $this->section('login');
        $url = $section['url'] ?? (Plugin::isLoaded('CakeDC/Users')
            ? ['plugin' => 'CakeDC/Users', 'controller' => 'Users', 'action' => 'login', 'prefix' => false]
            : '/login');

        return [
            'url' => is_array($url) ? $url : (string)$url,
            'redirectParam' => (string)($section['redirectParam'] ?? 'redirect'),
            'identityAttribute' => (string)($section['identityAttribute'] ?? 'identity'),
        ];
    }

    /**
     * The resource, or the list of resources, the Token authenticator that the cakedc/users integration registers
     * validates against, or null for the server's default resource.
     *
     * @return list<string>|string|null
     */
    public function usersResource(): string|array|null
    {
        $resource = $this->section('users')['resource'] ?? null;
        $valid = $resource === null || is_string($resource)
            || is_array($resource) && $resource !== [] && array_is_list($resource)
            && array_filter($resource, 'is_string') === $resource;
        if (!$valid) {
            throw new InvalidArgumentException(
                '"OAuthServer.users.resource" must be a resource identifier or a list of them.',
            );
        }

        /** @var list<string>|string|null $resource */
        return $resource;
    }

    /**
     * The name of the cookie the application's CsrfProtectionMiddleware sets (its `cookieName` option):
     * `OAuthServer.csrfCookieName`, default `csrfToken`. `OAuthServer::csrfSkip()` does not count that cookie as an
     * ambient credential.
     *
     * @return string
     * @throws \InvalidArgumentException When it is not a cookie name, or is the session cookie's.
     */
    public function csrfCookieName(): string
    {
        $name = $this->settings['csrfCookieName'] ?? 'csrfToken';
        // A cookie name is an RFC 7230 token: no separators, spaces or control characters.
        if (!is_string($name) || preg_match('/\A[!#$%&\'*+\-.^_`|~0-9A-Za-z]+\z/', $name) !== 1) {
            throw new InvalidArgumentException(
                '"OAuthServer.csrfCookieName" must be the name of the CSRF middleware\'s cookie '
                . '(its cookieName option).',
            );
        }
        $session = Configure::read('Session.cookie');
        if ($name === (is_string($session) && $session !== '' ? $session : session_name())) {
            throw new InvalidArgumentException(
                '"OAuthServer.csrfCookieName" is the session cookie\'s name: a session request on the token paths '
                . 'would count as having no credential and skip CSRF. Set it to the CSRF middleware\'s cookie.',
            );
        }

        return $name;
    }

    /**
     * What the names of the plugin's tables start with: `OAuthServer.tablePrefix`, default `oauth_`. The table
     * classes, the migrations and `oauth check` build every table name from it.
     *
     * It reads only its own key, so the migrations and `oauth check` have it when the rest of the configuration is
     * broken. The length leaves room for the names of the indexes, which take the prefix too (PostgreSQL cuts a
     * name at 63 characters).
     *
     * @return string
     * @throws \InvalidArgumentException When the setting is there and is not a valid prefix, null included.
     */
    public function tablePrefix(): string
    {
        $prefix = array_key_exists('tablePrefix', $this->settings)
            ? $this->settings['tablePrefix']
            : self::DEFAULT_TABLE_PREFIX;
        if (!is_string($prefix) || preg_match('/^[a-z][a-z0-9_]{0,19}\z/', $prefix) !== 1) {
            throw new InvalidArgumentException(
                '"OAuthServer.tablePrefix" must start with a lowercase letter and have only lowercase letters, '
                . 'digits and "_", 20 characters at most.',
            );
        }

        return $prefix;
    }

    /**
     * Where a bearer token of each declared resource is accepted, which is also where CSRF protection is skipped
     * for it. One setting decides it for the Token authenticators, the cakedc/users integration and
     * OAuthServer::csrfSkip(): `OAuthServer.tokenPaths`, either a list of path prefixes for every resource or a map
     * from resource identifier to its list. A resource it does not name lives at the path of its identifier; a
     * resource at the host root gets no path by itself (covering every route takes an explicit `['/']`). Read
     * without touching the secret.
     *
     * @return array<string, list<string>> Path prefixes by canonical resource identifier.
     * @throws \InvalidArgumentException For an invalid resource or `tokenPaths` setting.
     */
    public function resourcePaths(): array
    {
        $configured = $this->configuredTokenPaths();
        $paths = [];
        foreach ($this->pathConfig()->resources->all() as $resource) {
            $path = RequestPaths::ofResource($resource->identifier);
            $paths[$resource->identifier] = $configured['*']
                ?? $configured[$resource->identifier]
                ?? ($path === '/' ? [] : [$path]);
        }

        return $paths;
    }

    /**
     * Where a bearer token of the declared resource $resource is accepted (see resourcePaths()).
     *
     * @param string $resource A declared resource identifier, in any spelling.
     * @return list<string>
     * @throws \InvalidArgumentException When the resource is not declared, the settings are invalid, or the resource
     *   is at the host root and `OAuthServer.tokenPaths` gives it no paths.
     */
    public function pathsFor(string $resource): array
    {
        $identifier = $this->declaredResource($resource);
        if ($identifier === null) {
            throw new InvalidArgumentException(
                sprintf('The resource "%s" is not declared in OAuthServer.resources.', $resource),
            );
        }
        $paths = $this->resourcePaths()[$identifier];
        if ($paths === []) {
            throw new InvalidArgumentException(sprintf(
                'The resource "%s" is at the host root, so its token would be accepted on every route. Give it its '
                . 'paths in OAuthServer.tokenPaths: a list of path prefixes, or [\'/\'] to accept the token on every '
                . 'route.',
                $identifier,
            ));
        }

        return $paths;
    }

    /**
     * Every path where a bearer token of this server is accepted, for any resource.
     *
     * @return list<string>
     * @throws \InvalidArgumentException For an invalid resource or `tokenPaths` setting.
     */
    public function bearerPaths(): array
    {
        return array_values(array_unique(array_merge(...array_values($this->resourcePaths()))));
    }

    /**
     * `OAuthServer.tokenPaths`, normalized: `['*' => paths]` for a list, the paths by canonical resource identifier
     * for a map, `[]` when it is not set.
     *
     * @return array<string, list<string>>
     * @throws \InvalidArgumentException
     */
    private function configuredTokenPaths(): array
    {
        $value = $this->settings['tokenPaths'] ?? null;
        if ($value === null) {
            return [];
        }
        if (!is_array($value) || $value === [] || array_is_list($value)) {
            return ['*' => self::pathList($value, 'OAuthServer.tokenPaths') ?? []];
        }
        $paths = [];
        foreach ($value as $resource => $list) {
            $identifier = is_string($resource) ? $this->declaredResource($resource) : null;
            if ($identifier === null) {
                throw new InvalidArgumentException(sprintf(
                    '"OAuthServer.tokenPaths" must be a list of path prefixes, or a map from declared resource '
                    . 'identifier to its list; "%s" is not a declared resource.',
                    (string)$resource,
                ));
            }
            $paths[$identifier] = self::pathList($list, sprintf('OAuthServer.tokenPaths.%s', $resource)) ?? [];
        }

        return $paths;
    }

    /**
     * The canonical identifier of the declared resource $identifier (in any spelling), or null when it is not
     * declared. Read without touching the secret.
     *
     * @param string $identifier A resource identifier.
     * @return string|null
     * @throws \InvalidArgumentException For an invalid resource setting.
     */
    public function declaredResource(string $identifier): ?string
    {
        return $this->pathConfig()->resources->get($identifier)?->identifier;
    }

    /**
     * The identifier of the server's default resource, validated without touching the secret.
     *
     * @return string
     * @throws \InvalidArgumentException For an invalid resource setting.
     */
    public function defaultResourceIdentifier(): string
    {
        return $this->pathConfig()->resources->defaultResource()->identifier;
    }

    /**
     * A list of path prefixes setting, normalized.
     *
     * @param mixed $value The raw setting.
     * @param string $setting Setting name, for the error.
     * @return list<string>|null
     * @throws \InvalidArgumentException
     */
    private static function pathList(mixed $value, string $setting): ?array
    {
        if ($value === null) {
            return null;
        }
        $paths = [];
        foreach (is_array($value) ? $value : [] as $path) {
            $normalized = is_string($path) && str_starts_with($path, '/') ? RequestPaths::normalize($path) : null;
            if ($normalized === null) {
                $paths = [];
                break;
            }
            $paths[] = $normalized;
        }
        if ($paths === []) {
            throw new InvalidArgumentException(
                sprintf('"%s" must be a non-empty list of path prefixes that start with "/".', $setting),
            );
        }

        return $paths;
    }

    /**
     * Layout of the consent and error pages: null for the plugin's, false for none.
     *
     * @return string|false|null
     */
    public function consentLayout(): string|false|null
    {
        return self::layout($this->section('consent')['layout'] ?? null, 'consent');
    }

    /**
     * Layout of the connections page: null for the plugin's, false for none.
     *
     * @return string|false|null
     */
    public function connectionsLayout(): string|false|null
    {
        return self::layout($this->section('connections')['layout'] ?? null, 'connections');
    }

    /**
     * The client admin pages: off unless `enabled`, and then `canManage` says who may use them.
     *
     * @return array{enabled: bool, canManage: callable|null, layout: string|false|null}
     * @throws \InvalidArgumentException
     */
    public function admin(): array
    {
        $section = $this->section('admin');
        $enabled = $section['enabled'] ?? false;
        if (!is_bool($enabled)) {
            throw new InvalidArgumentException('"OAuthServer.admin.enabled" must be true or false.');
        }

        return [
            'enabled' => $enabled,
            'canManage' => self::callable($section, 'admin', 'canManage'),
            'layout' => self::layout($section['layout'] ?? null, 'admin'),
        ];
    }

    /**
     * Whether the client admin pages get their routes: `OAuthServer.admin.enabled` is true.
     *
     * Read on its own, like lenientRouting(), and never throws: with an invalid setting elsewhere in the
     * configuration, the admin section included, the pages keep their routes and answer 503 (the reason goes to the
     * `oauth` log) instead of 404. Only `true` connects them; any other value connects nothing.
     *
     * @return bool
     */
    public function adminEnabled(): bool
    {
        $section = $this->settings['admin'] ?? null;

        return is_array($section) && ($section['enabled'] ?? null) === true;
    }

    /**
     * The Cake cache configuration for rate limiting; null disables it.
     *
     * @return string|null
     */
    public function rateLimitCache(): ?string
    {
        $rateLimit = $this->settings['rateLimit'] ?? [];
        if (!is_array($rateLimit) || !array_key_exists('cache', $rateLimit)) {
            return 'default';
        }

        return $rateLimit['cache'] === null ? null : (string)$rateLimit['cache'];
    }

    /**
     * Path prefix of the endpoints below the issuer, as validated by the core.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    public function routePrefix(): string
    {
        return $this->routing()['prefix'];
    }

    /**
     * Path of the authorization server metadata, as the core serves it.
     *
     * @return string
     * @throws \InvalidArgumentException
     */
    public function metadataPath(): string
    {
        return $this->routing()['metadata'];
    }

    /**
     * A plugin section, failing on unknown keys.
     *
     * @param string $name Section name.
     * @return array<string, mixed>
     * @throws \InvalidArgumentException
     */
    private function section(string $name): array
    {
        $section = $this->settings[$name] ?? [];
        // `connections` accepts true or false as shorthand for its `enabled` key.
        if ($name === 'connections' && is_bool($section)) {
            return ['enabled' => $section];
        }
        if (!is_array($section)) {
            throw new InvalidArgumentException(sprintf('"OAuthServer.%s" must be an array.', $name));
        }
        if ($name === 'users' && array_key_exists('paths', $section)) {
            throw new InvalidArgumentException(
                '"OAuthServer.users.paths" was removed in 1.0.0: set the paths of the resource in '
                . 'OAuthServer.tokenPaths, which the integration\'s Token authenticator and csrfSkip() both read.',
            );
        }
        $unknown = array_diff(array_keys($section), self::PLUGIN_SECTIONS[$name]);
        if ($unknown !== []) {
            throw new InvalidArgumentException(
                sprintf('Unknown setting "OAuthServer.%s.%s".', $name, implode('", "', $unknown)),
            );
        }

        /** @var array<string, mixed> $section */
        return $section;
    }

    /**
     * A callable setting, or null.
     *
     * @param array<string, mixed> $section Section.
     * @param string $name Section name, for the error.
     * @param string $key Setting name.
     * @return callable|null
     * @throws \InvalidArgumentException
     */
    private static function callable(array $section, string $name, string $key): ?callable
    {
        $value = $section[$key] ?? null;
        if ($value !== null && !is_callable($value)) {
            throw new InvalidArgumentException(sprintf('"OAuthServer.%s.%s" must be callable.', $name, $key));
        }

        return $value;
    }

    /**
     * A layout setting.
     *
     * @param mixed $value The raw setting.
     * @param string $section Section name, for the error.
     * @return string|false|null
     * @throws \InvalidArgumentException
     */
    private static function layout(mixed $value, string $section): string|false|null
    {
        if ($value !== null && $value !== false && !is_string($value)) {
            throw new InvalidArgumentException(
                sprintf('"OAuthServer.%s.layout" must be a layout name, false or null.', $section),
            );
        }

        return $value;
    }
}

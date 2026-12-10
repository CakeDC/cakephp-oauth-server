<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Server;

use Cake\Cache\Cache;
use Cake\Http\ServerRequest;
use CakeDC\OAuth\Server\AuthorizationServer;
use CakeDC\OAuth\Server\Client\Cimd\DnsResolverInterface;
use CakeDC\OAuth\Server\Client\Cimd\HttpTransportInterface;
use CakeDC\OAuth\Server\Http\ClientIp;
use CakeDC\OAuth\Server\Owner\UserProviderInterface;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Event\CakeEventDispatcher;
use CakeDC\OAuthServer\Identity\OrmUserProvider;
use CakeDC\OAuthServer\Identity\SessionUserContext;
use CakeDC\OAuthServer\Log\CakeLogger;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\View\CakeConnectionsRenderer;
use CakeDC\OAuthServer\View\CakeConsentRenderer;
use CakeDC\OAuthServer\View\CakeErrorPageRenderer;
use InvalidArgumentException;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\StreamFactory;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Builds the core authorization server with the plugin's Cake implementations.
 *
 * @internal
 */
final class ServerFactory
{
    /**
     * Replacement services for tests (OAuthTestTrait::oauthReplaceServices()).
     *
     * @var array{clock?: \Psr\Clock\ClockInterface, transport?: \CakeDC\OAuth\Server\Client\Cimd\HttpTransportInterface, dns?: \CakeDC\OAuth\Server\Client\Cimd\DnsResolverInterface}
     */
    private static array $replacements = [];

    /**
     * Replaces the clock, the metadata transport and the DNS resolver of the servers built from now on; an empty
     * array restores the real ones.
     *
     * @internal Used by OAuthTestTrait::oauthReplaceServices().
     * @param array{clock?: \Psr\Clock\ClockInterface, transport?: \CakeDC\OAuth\Server\Client\Cimd\HttpTransportInterface, dns?: \CakeDC\OAuth\Server\Client\Cimd\DnsResolverInterface} $services
     * @return void
     */
    public static function replaceServices(array $services): void
    {
        self::$replacements = $services;
    }

    /**
     * @param \CakeDC\OAuthServer\Config\PluginConfig $config Configuration.
     */
    public function __construct(private readonly PluginConfig $config)
    {
    }

    /**
     * A server; pages render with $request (its CSRF token and base path) when given.
     *
     * @param \Cake\Http\ServerRequest|null $request The current request.
     * @return \CakeDC\OAuth\Server\AuthorizationServer
     * @throws \InvalidArgumentException For an invalid configuration.
     */
    public function create(?ServerRequest $request = null): AuthorizationServer
    {
        // Every invalid setting keeps the server from being built, also the ones only the plugin reads.
        $this->config->validatePluginSettings();
        $users = $this->userProvider();
        $services = self::$replacements;
        $cache = $this->config->rateLimitCache();
        $clock = $services['clock'] ?? null;
        $transport = $services['transport'] ?? null;
        $dns = $services['dns'] ?? null;

        return new AuthorizationServer(
            $this->config->serverConfig(),
            new OrmStorage(),
            $users,
            $this->userContext($users),
            new ResponseFactory(),
            new StreamFactory(),
            events: new CakeEventDispatcher(),
            cache: $cache === null ? null : Cache::pool($cache),
            clock: $clock instanceof ClockInterface ? $clock : null,
            logger: new CakeLogger(),
            transport: $transport instanceof HttpTransportInterface ? $transport : null,
            dns: $dns instanceof DnsResolverInterface ? $dns : null,
            consentRenderer: new CakeConsentRenderer($request, $this->config->consentLayout()),
            connectionsRenderer: new CakeConnectionsRenderer($request, $this->config->connectionsLayout()),
            errorPageRenderer: new CakeErrorPageRenderer($request, $this->config->consentLayout()),
            clientIp: self::clientIp(...),
        );
    }

    /**
     * The person signed in with the application's browser login, as the consent and connections pages find them:
     * reloaded through $users, sent to the configured login page when there is none.
     *
     * @param \CakeDC\OAuth\Server\Owner\UserProviderInterface|null $users Reloads people; the configured provider
     *   when null.
     * @return \CakeDC\OAuthServer\Identity\SessionUserContext
     * @throws \InvalidArgumentException For an invalid user provider setting.
     */
    public function userContext(?UserProviderInterface $users = null): SessionUserContext
    {
        $users ??= $this->userProvider();
        $login = $this->config->login();

        return new SessionUserContext(
            $users,
            $login['url'],
            $login['redirectParam'],
            $login['identityAttribute'],
            $users instanceof OrmUserProvider ? $users->keyField(...) : 'id',
        );
    }

    /**
     * The client address used for rate limiting: Cake's, or 'unknown' where Cake has none.
     *
     * Behind the proxies of `setTrustedProxies()` it is the last address of `X-Forwarded-For` that is not one of them,
     * since each proxy adds the one it was called from at the end: what comes before it, the client may have written.
     * Worked out here, so that it does not depend on the release of CakePHP.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request The request.
     * @return string
     */
    public static function clientIp(ServerRequestInterface $request): string
    {
        if (!$request instanceof ServerRequest) {
            return ClientIp::fromServerParams($request);
        }
        $proxies = $request->trustProxy ? $request->getTrustedProxies() : [];
        $forwarded = $proxies === [] ? '' : (string)$request->getEnv('HTTP_X_FORWARDED_FOR');
        if ($forwarded !== '') {
            foreach (array_reverse(array_map('trim', explode(',', $forwarded))) as $address) {
                if ($address !== '' && !in_array($address, $proxies, true)) {
                    return $address;
                }
            }

            // Only proxies in the header: one of them asks on its own.
            return (string)$request->getEnv('REMOTE_ADDR') ?: 'unknown';
        }
        $ip = $request->clientIp();

        // Cake answers '' without REMOTE_ADDR (CLI, integration tests); the core uses 'unknown'.
        return $ip !== '' ? $ip : 'unknown';
    }

    /**
     * The configured user provider: the ORM provider, another class built with the same settings,
     * or an instance.
     *
     * @return \CakeDC\OAuth\Server\Owner\UserProviderInterface
     * @throws \InvalidArgumentException
     */
    public function userProvider(): UserProviderInterface
    {
        $settings = $this->config->userProvider();
        $class = $settings['className'];
        if ($class instanceof UserProviderInterface) {
            return $class;
        }
        if ($class === OrmUserProvider::class) {
            return new OrmUserProvider($settings);
        }
        $provider = is_string($class) && class_exists($class) ? new $class($settings) : null;
        if (!$provider instanceof UserProviderInterface) {
            throw new InvalidArgumentException(
                '"OAuthServer.userProvider.className" must implement UserProviderInterface.',
            );
        }

        return $provider;
    }
}

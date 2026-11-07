<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Authenticator;

use Authentication\Authenticator\AbstractAuthenticator;
use Authentication\Authenticator\AuthenticationRequiredException;
use Authentication\Authenticator\Result;
use Authentication\Authenticator\ResultInterface;
use Authentication\Authenticator\StatelessInterface;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuth\Server\Token\ValidationFailure;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Http\RequestPaths;
use CakeDC\OAuthServer\Identity\OAuthIdentity;
use CakeDC\OAuthServer\Log\CakeLogger;
use CakeDC\OAuthServer\OAuthServer;
use InvalidArgumentException;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

/**
 * Authenticates requests carrying a bearer token of this server, below the path of the token's resource.
 * Load it as `CakeDC/OAuthServer.Token`.
 *
 * A token is for one resource, and that resource lives at its URL: `OAuthServer.tokenPaths` (default: the path of
 * the resource identifier, `/api` for `http://localhost/api`) lists the path prefixes where the authenticator
 * authenticates, matched on segment boundaries. OAuthServer::csrfSkip() reads the same setting. Both the request path and the static part of the template of
 * the route that matched it must be within them: `/mcp/account/delete` routed by `/{tenant}/account/delete`
 * is outside `/mcp`, because the router, not the path, decides which action runs. A request that carries this
 * server's token outside them, or that was not routed yet, is challenged with 401 and never authenticated, so
 * a token for the API cannot act as the person on a session route that is not below the API's path. Routes
 * of a resource therefore need a static prefix within its paths. A resource at the host root needs its paths in
 * `OAuthServer.tokenPaths` (`['/']` covers every route).
 *
 * Building it reads no configuration, so a broken `OAuthServer` configuration (or a wrong `resource`
 * option) cannot take every page of the application down. The resource, the paths and the server are resolved
 * on the first request that carries a bearer token with this server's prefix; when that fails the request is
 * refused with 401 (never passed on to the next authenticator) and the reason goes to the `oauth` log. When even
 * the `tokenPrefix` setting cannot be read, every bearer token is treated as this server's and refused.
 *
 * It is stateless: the identity is never persisted, so a bearer request cannot become a browser login.
 */
class TokenAuthenticator extends AbstractAuthenticator implements StatelessInterface
{
    /**
     * @var array<string, mixed>
     */
    protected array $_defaultConfig = [
        'resource' => null,
        'resourceMetadataUrl' => null,
        'skipTwoFactorVerify' => true,
    ];

    /**
     * @var list<array{resource: string, paths: list<string>}>|null
     */
    private ?array $resolved = null;

    private ?string $failure = null;

    /**
     * The resources this authenticator validates tokens for, each with the path prefixes where it accepts their
     * tokens, from its `resource` option (one identifier, a list of them, or null for the server's default
     * resource) and the `OAuthServer` configuration (read without the secret).
     *
     * @internal Used by the plugin and by `oauth check`; not part of the public API.
     * @return list<array{resource: string, paths: list<string>}>
     * @throws \InvalidArgumentException When a resource is not declared in the server configuration, when
     *   `OAuthServer.tokenPaths` is invalid, when a resource is at the host root without token paths, or when the
     *   authenticator sets an option 1.0.0 removed (`paths`, `header`).
     */
    public function resolve(): array
    {
        if ($this->resolved !== null) {
            return $this->resolved;
        }
        foreach (
            ['header' => 'bearer tokens are read from Authorization (RFC 6750), where '
            . 'OAuthServer::csrfSkip() looks for them too', 'paths' => 'set the paths of the resource in '
            . 'OAuthServer.tokenPaths, which OAuthServer::csrfSkip() reads too'] as $option => $instead
        ) {
            if ($this->getConfig($option) !== null) {
                throw new InvalidArgumentException(sprintf(
                    'The Token authenticator sets the "%s" option, which 1.0.0 removed: %s. Remove the option.',
                    $option,
                    $instead,
                ));
            }
        }
        $config = PluginConfig::fromConfigure();
        $option = $this->getConfig('resource');
        $options = match (true) {
            $option === null => [$config->defaultResourceIdentifier()],
            is_array($option) => $option,
            default => [$option],
        };
        $resolved = [];
        foreach ($options === [] ? [null] : $options as $value) {
            $resource = is_string($value) ? $config->declaredResource($value) : null;
            if ($resource === null) {
                throw new InvalidArgumentException(sprintf(
                    'The resource "%s" of the Token authenticator is not declared in OAuthServer.resources.',
                    is_string($value) ? $value : get_debug_type($value),
                ));
            }
            $resolved[$resource] = ['resource' => $resource, 'paths' => $config->pathsFor($resource)];
        }

        return $this->resolved = array_values($resolved);
    }

    /**
     * @inheritDoc
     */
    public function authenticate(ServerRequestInterface $request): ResultInterface
    {
        $this->failure = null;
        $token = $this->ownToken($request);
        if ($token === null || self::isServerEndpoint($request)) {
            return new Result(null, Result::FAILURE_CREDENTIALS_MISSING);
        }
        if ($this->isRefreshToken($token)) {
            // Never a bearer token, and never looked up: refused on its prefix.
            $this->failure = 'A refresh token is not an access token.';

            return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [$this->failure]);
        }
        try {
            $targets = $this->resolve();
        } catch (Throwable $e) {
            return $this->unusable(
                $request,
                'its resource and paths cannot be resolved from its options and the OAuthServer configuration',
                $e,
            );
        }
        $here = array_values(array_filter(
            $targets,
            fn(array $target): bool => RequestPaths::routedWithin($request, $target['paths']),
        ));
        if ($here === []) {
            $this->failure = 'The access token is not valid at this address.';

            return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [$this->failure]);
        }
        try {
            $server = OAuthServer::server();
            $validator = $server->tokenValidator();
            if (count($here) > 1) {
                // Several resources accept tokens here: the token's own resource first, so a refusal names its
                // real reason (expired, revoked) rather than "issued for another resource".
                $own = $server->storage()->findTokenByHash(TokenGenerator::hash($token))?->resource;
                usort(
                    $here,
                    fn(array $a, array $b): int => (int)($b['resource'] === $own) - (int)($a['resource'] === $own),
                );
            }
        } catch (Throwable $e) {
            return $this->unusable($request, 'the OAuth server cannot be built from the OAuthServer configuration', $e);
        }
        $failures = [];
        foreach ($here as $target) {
            $result = $validator->validate($token, $target['resource']);
            if (!$result instanceof ValidationFailure) {
                return new Result(new OAuthIdentity($result), Result::SUCCESS);
            }
            $failures[] = $result->description;
        }
        $this->failure = $failures[0];

        return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [$this->failure]);
    }

    /**
     * Refuses a token of this server that cannot be checked because of the authenticator's options or the
     * configuration, and logs why.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request The request.
     * @param string $cause What could not be done.
     * @param \Throwable $error What failed.
     * @return \Authentication\Authenticator\ResultInterface
     */
    private function unusable(ServerRequestInterface $request, string $cause, Throwable $error): ResultInterface
    {
        (new CakeLogger())->error(
            'The Token authenticator refused a bearer token at {path}: {cause}. {message}',
            [
                'path' => $request->getUri()->getPath(),
                'cause' => $cause,
                'message' => $error->getMessage(),
                'exception' => $error,
            ],
        );
        $this->failure = 'The access token cannot be validated.';

        return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [$this->failure]);
    }

    /**
     * Challenges only requests that carried one of this server's tokens: anonymous requests and
     * other bearer schemes are left to the application and to the next authenticators.
     *
     * @inheritDoc
     */
    public function unauthorizedChallenge(ServerRequestInterface $request): void
    {
        if ($this->ownToken($request) === null || self::isServerEndpoint($request)) {
            return;
        }
        $description = $this->failure ?? 'The access token is invalid.';
        $parts = [];
        $metadata = $this->getConfig('resourceMetadataUrl');
        if (is_string($metadata) && $metadata !== '') {
            $parts[] = 'resource_metadata="' . self::quote($metadata) . '"';
        }
        $parts[] = 'error="invalid_token"';
        $parts[] = 'error_description="' . self::quote($description) . '"';

        throw new AuthenticationRequiredException(
            [
                'WWW-Authenticate' => 'Bearer ' . implode(', ', $parts),
                'Content-Type' => 'application/json',
                'Cache-Control' => 'no-store',
                'Pragma' => 'no-cache',
            ],
            (string)json_encode(['error' => 'invalid_token', 'error_description' => $description]),
        );
    }

    /**
     * The bearer token of the request when it carries this server's access, personal or refresh prefix, or null.
     * The prefix is read as configured, without building the server; when it cannot be read every bearer token
     * counts as this server's, so it is refused rather than passed on.
     */
    private function ownToken(ServerRequestInterface $request): ?string
    {
        $header = $request->getHeaderLine('Authorization');
        if (preg_match('/^Bearer +([A-Za-z0-9\-._~+\/]+=*) *\z/i', $header, $matches) !== 1) {
            return null;
        }
        $prefix = PluginConfig::fromConfigure()->configuredTokenPrefix();
        if ($prefix !== null) {
            foreach (['_at_', '_pat_', '_rt_'] as $kind) {
                if (str_starts_with($matches[1], $prefix . $kind)) {
                    return $matches[1];
                }
            }

            return null;
        }

        return $matches[1];
    }

    /**
     * Whether the router sent $request to one of the endpoints OAuth clients call (the metadata document, token,
     * register, revoke, introspect). They answer as their RFCs say, whatever bearer token a client's HTTP layer
     * adds to every request, so the authenticator leaves them alone. The consent and connections pages are not
     * among them: they are session pages.
     */
    private static function isServerEndpoint(ServerRequestInterface $request): bool
    {
        $params = $request->getAttribute('params');

        return is_array($params)
            && ($params['plugin'] ?? null) === 'CakeDC/OAuthServer'
            && ($params['controller'] ?? null) === 'OAuth'
            && in_array($params['action'] ?? null, ['metadata', 'token', 'register', 'revoke', 'introspect'], true);
    }

    /**
     * Whether $token has this server's refresh prefix.
     */
    private function isRefreshToken(string $token): bool
    {
        $prefix = PluginConfig::fromConfigure()->configuredTokenPrefix();

        return $prefix !== null && str_starts_with($token, $prefix . '_rt_');
    }

    /**
     * A quoted-string value without control characters.
     */
    private static function quote(string $value): string
    {
        return str_replace(['\\', '"'], ['\\\\', '\\"'], preg_replace('/[\x00-\x1F\x7F]/', '', $value) ?? '');
    }
}

<?php
declare(strict_types=1);

namespace TestApp;

use ArrayAccess;
use Authentication\AuthenticationService;
use Authentication\AuthenticationServiceInterface;
use Authentication\AuthenticationServiceProviderInterface;
use Authentication\Identity;
use Authentication\Middleware\AuthenticationMiddleware;
use Authorization\AuthorizationService;
use Authorization\AuthorizationServiceInterface;
use Authorization\AuthorizationServiceProviderInterface;
use Authorization\Middleware\AuthorizationMiddleware;
use Authorization\Middleware\RequestAuthorizationMiddleware;
use Authorization\Policy\MapResolver;
use Cake\Core\Configure;
use Cake\Error\Middleware\ErrorHandlerMiddleware;
use Cake\Http\BaseApplication;
use Cake\Http\Middleware\BodyParserMiddleware;
use Cake\Http\Middleware\CsrfProtectionMiddleware;
use Cake\Http\MiddlewareQueue;
use Cake\Http\ServerRequest;
use Cake\Routing\Middleware\RoutingMiddleware;
use Cake\Routing\RouteBuilder;
use Cake\Routing\Router;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TestApp\Policy\RequestPolicy;

/**
 * A host application with the usual middleware: CSRF, session authentication, the plugin's token
 * authenticator and an authorization middleware that requires a check on every action. The client admin pages are
 * checked by a request policy, as a host lets its administrators in.
 */
class Application extends BaseApplication implements
    AuthenticationServiceProviderInterface,
    AuthorizationServiceProviderInterface
{
    /**
     * @return void
     */
    public function bootstrap(): void
    {
        $this->addPlugin(OAuthServerPlugin::class);
    }

    /**
     * @param \Cake\Http\MiddlewareQueue $middlewareQueue The queue.
     * @return \Cake\Http\MiddlewareQueue
     */
    public function middleware(MiddlewareQueue $middlewareQueue): MiddlewareQueue
    {
        // Tests may play a host whose CSRF middleware skips every request ('skip') or that has none ('none').
        $mode = Configure::read('TestApp.csrf');
        $csrf = new CsrfProtectionMiddleware();
        $csrf->skipCheckCallback(
            fn(ServerRequestInterface $request): bool => $mode === 'skip' || OAuthServer::csrfSkip($request),
        );
        $middlewareQueue
            ->add(new ErrorHandlerMiddleware())
            ->add(new RoutingMiddleware($this))
            ->add(new BodyParserMiddleware());
        if ($mode !== 'none') {
            $middlewareQueue->add($csrf);
        }

        return $middlewareQueue
            ->add(new AuthenticationMiddleware($this))
            ->add(new AuthorizationMiddleware($this, [
                'requireAuthorizationCheck' => true,
                'identityAttribute' => Configure::read('TestApp.identityAttribute', 'identity'),
            ]))
            ->add(function (ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface {
                $params = $request->getAttribute('params');
                if (is_array($params) && ($params['controller'] ?? null) === 'OAuthClients') {
                    return (new RequestAuthorizationMiddleware([
                        'identityAttribute' => Configure::read('TestApp.identityAttribute', 'identity'),
                    ]))->process($request, $handler);
                }

                return $handler->handle($request);
            });
    }

    /**
     * @param \Cake\Routing\RouteBuilder $routes The builder.
     * @return void
     */
    public function routes(RouteBuilder $routes): void
    {
        $routes->scope('/', function (RouteBuilder $builder): void {
            // CakePHP 4 runs this for every request of a test and refuses a name twice.
            $named = isset(Router::getRouteCollection()->named()['login']);
            $builder->connect(
                '/login',
                ['controller' => 'Pages', 'action' => 'login'],
                $named ? [] : ['_name' => 'login'],
            );
            $builder->connect('/api/me', ['controller' => 'Pages', 'action' => 'me']);
            // Deeper API routes, and a sibling whose name starts with "api".
            $builder->connect('/api/**', ['controller' => 'Pages', 'action' => 'me']);
            $builder->connect('/apix/**', ['controller' => 'Pages', 'action' => 'me']);
            // An MCP endpoint: Streamable HTTP posts every message here.
            $builder->connect('/mcp', ['controller' => 'Pages', 'action' => 'mcp']);
            // The client admin controller routed by hand, to check it answers 404 whenever the admin pages are off.
            $builder->connect('/clients-by-hand', [
                'plugin' => 'CakeDC/OAuthServer',
                'controller' => 'OAuthClients',
                'action' => 'index',
            ]);
            // A session route that changes state.
            // Routes whose first segment is a free parameter: an encoded slash must not reach them as a path,
            // and a path that looks like a resource's (/mcp/account/delete) must not carry its token there.
            $builder->connect('/{tenant}/account/delete', ['controller' => 'Pages', 'action' => 'deleteAccount']);
            $builder->connect('/{slug}', ['controller' => 'Pages', 'action' => 'deleteAccount'])
                ->setPatterns(['slug' => '[^/]+']);
            $builder->connect('/account/delete', ['controller' => 'Pages', 'action' => 'deleteAccount']);
            $builder->fallbacks();
        });
    }

    /**
     * @param \Psr\Http\Message\ServerRequestInterface $request The request.
     * @return \Authentication\AuthenticationServiceInterface
     */
    public function getAuthenticationService(ServerRequestInterface $request): AuthenticationServiceInterface
    {
        $config = ['identityAttribute' => Configure::read('TestApp.identityAttribute', 'identity')];
        $key = Configure::read('TestApp.identityKey');
        if (is_string($key)) {
            // A host whose people are keyed by another column than `id`.
            $config['identityClass'] = fn(array|ArrayAccess $data): Identity => new Identity($data, [
                'fieldMap' => ['id' => $key],
            ]);
        }
        $service = new AuthenticationService($config);
        // Tests may point the authenticator at another resource or give it other paths.
        $token = (array)Configure::read('TestApp.tokenAuthenticator', ['resource' => 'http://localhost/api']);
        // The token comes first: a session cookie must not hide a revoked or foreign bearer token.
        $service->loadAuthenticator('CakeDC/OAuthServer.Token', $token);
        $service->loadAuthenticator('Authentication.Session', ['sessionKey' => 'Auth']);

        return $service;
    }

    /**
     * @param \Psr\Http\Message\ServerRequestInterface $request The request.
     * @return \Authorization\AuthorizationServiceInterface
     */
    public function getAuthorizationService(ServerRequestInterface $request): AuthorizationServiceInterface
    {
        return new AuthorizationService(new MapResolver([ServerRequest::class => new RequestPolicy()]));
    }
}

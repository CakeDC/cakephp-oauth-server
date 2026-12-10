<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase;

use Cake\Core\Configure;
use Cake\Routing\Router;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\Authenticator\OAuthServerTokenAuthenticator;
use CakeDC\OAuthServer\Authenticator\TokenAuthenticator;
use CakeDC\OAuthServer\Authenticator\UsersOneTimeTokenAuthenticator;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Controller\OAuthClientsController;
use CakeDC\OAuthServer\Controller\OAuthController;
use CakeDC\OAuthServer\Controller\ServerUnavailableTrait;
use CakeDC\OAuthServer\Database\Type\UtcDateTimeType;
use CakeDC\OAuthServer\Event\CakeEventDispatcher;
use CakeDC\OAuthServer\Http\RequestPaths;
use CakeDC\OAuthServer\I18n\PluginMessagesLoader;
use CakeDC\OAuthServer\Identity\OAuthIdentity;
use CakeDC\OAuthServer\Identity\OrmUserProvider;
use CakeDC\OAuthServer\Identity\SessionUserContext;
use CakeDC\OAuthServer\Integration\RbacPermissionsProvider;
use CakeDC\OAuthServer\Integration\UsersIntegration;
use CakeDC\OAuthServer\Log\CakeLogger;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use CakeDC\OAuthServer\Server\ServerFactory;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\View\CakeConnectionsRenderer;
use CakeDC\OAuthServer\View\CakeConsentRenderer;
use CakeDC\OAuthServer\View\CakeErrorPageRenderer;
use CakeDC\OAuthServer\View\CakeTemplateRenderer;
use CakeDC\OAuthServer\View\PageCsp;
use CakeDC\OAuthServer\View\QuotedName;
use ReflectionClass;
use ReflectionMethod;

/**
 * The public API boundary before 1.0 is written in the docblocks.
 */
class PublicApiTest extends TestCase
{
    public function testInternalClassesAreMarked(): void
    {
        $internal = [
            PluginConfig::class, ServerFactory::class, CakeTemplateRenderer::class, CakeConnectionsRenderer::class,
            CakeConsentRenderer::class, CakeErrorPageRenderer::class, UsersIntegration::class,
            PluginMessagesLoader::class, UtcDateTimeType::class, RbacPermissionsProvider::class,
            CakeEventDispatcher::class, CakeLogger::class, RequestPaths::class, UsersOneTimeTokenAuthenticator::class,
            OAuthController::class, PageCsp::class, OAuthClientsController::class, ServerUnavailableTrait::class,
        ];
        foreach ($internal as $class) {
            $this->assertStringContainsString('@internal', (string)(new ReflectionClass($class))->getDocComment(), $class);
        }
    }

    public function testPublicClassesAreNotMarked(): void
    {
        $public = [
            OAuthServerPlugin::class, OAuthServer::class, TokenAuthenticator::class,
            OAuthServerTokenAuthenticator::class, OAuthIdentity::class, OrmStorage::class, OrmUserProvider::class,
            SessionUserContext::class, QuotedName::class,
        ];
        foreach ($public as $class) {
            $this->assertStringNotContainsString('@internal', (string)(new ReflectionClass($class))->getDocComment(), $class);
        }
    }

    public function testTheResolverOfTheTokenAuthenticatorIsInternal(): void
    {
        $this->assertStringContainsString(
            '@internal',
            (string)(new ReflectionMethod(TokenAuthenticator::class, 'resolve'))->getDocComment(),
        );
    }

    /**
     * The facade holds the public API only: what the plugin's own code needs lives in internal classes.
     */
    public function testTheFacadeHasOnlyPublicMethods(): void
    {
        $methods = array_map(
            fn(ReflectionMethod $method): string => $method->getName(),
            (new ReflectionClass(OAuthServer::class))->getMethods(ReflectionMethod::IS_PUBLIC),
        );

        $this->assertEqualsCanonicalizing(['server', 'reset', 'csrfSkip', 'token', 'rbacPermissions'], $methods);
        foreach ($methods as $method) {
            $this->assertStringNotContainsString(
                '@internal',
                (string)(new ReflectionMethod(OAuthServer::class, $method))->getDocComment(),
                $method,
            );
        }
    }

    public function testTheRoutesAreNamed(): void
    {
        Configure::write('OAuthServer.admin', ['enabled' => true, 'canManage' => fn(): bool => false]);
        Router::reload();
        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));
        $names = [
            'oauth.metadata' => '/.well-known/oauth-authorization-server',
            'oauth.authorize' => '/oauth/authorize',
            'oauth.token' => '/oauth/token',
            'oauth.register' => '/oauth/register',
            'oauth.revoke' => '/oauth/revoke',
            'oauth.introspect' => '/oauth/introspect',
            'oauth.connections' => '/oauth/connections',
            'oauth.admin.clients' => '/oauth/admin/clients',
            'oauth.admin.clients.add' => '/oauth/admin/clients/new',
            'oauth.admin.clients.credentials' => '/oauth/admin/clients/credentials',
        ];
        foreach ($names as $name => $path) {
            $this->assertSame($path, Router::url(['_name' => $name]), $name);
        }
        $id = '0b5b2a3e-1f6d-4c1e-9a55-3f1f2a8d4c7e';
        $client = [
            'oauth.admin.clients.view' => '',
            'oauth.admin.clients.edit' => '/edit',
            'oauth.admin.clients.secret' => '/secret',
            'oauth.admin.clients.revoke' => '/revoke',
            'oauth.admin.clients.sessions' => '/sessions',
        ];
        foreach ($client as $name => $suffix) {
            $url = Router::url(['_name' => $name, 'id' => $id]);
            $this->assertSame('/oauth/admin/clients/' . $id . $suffix, $url, $name);
        }
    }
}

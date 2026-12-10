<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase;

use Cake\Core\Configure;
use Cake\Http\ServerRequest;
use Cake\Routing\Router;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use CakeDC\OAuthServer\Test\Support\ConsoleTestTrait;
use CakeDC\OAuthServer\Test\Support\Fixtures;

/**
 * CakePHP 4 connects the routes of the plugins again for every request and command of a test, on top of those already
 * there, and refuses a name that exists. An application that installs the plugin must not notice.
 */
class RoutesTest extends TestCase
{
    use ConsoleTestTrait;
    use IntegrationTestTrait;

    protected $fixtures = Fixtures::ALL;

    protected function setUp(): void
    {
        parent::setUp();
        OAuthServer::reset();
    }

    protected function tearDown(): void
    {
        Configure::delete('OAuthServer.admin');
        OAuthServer::reset();
        parent::tearDown();
    }

    /**
     * Turns the client admin pages on.
     *
     * @return void
     */
    private function enableAdmin(): void
    {
        Configure::write('OAuthServer.admin', ['enabled' => true, 'canManage' => fn(): bool => true]);
        OAuthServer::reset();
    }

    public function testTwoRequestsInOneTestReachTheEndpoints(): void
    {
        foreach (['first', 'second'] as $request) {
            $this->get('/.well-known/oauth-authorization-server');

            $this->assertResponseCode(200, $request);
            $this->assertResponseContains('"issuer":"http://localhost"', $request);
        }
    }

    public function testTwoCommandsInOneTestWork(): void
    {
        $this->exec('oauth client list');
        $this->assertExitSuccess();

        $this->exec('oauth client list');
        $this->assertExitSuccess();
    }

    public function testARequestAfterACommandReachesTheEndpoints(): void
    {
        $this->exec('oauth client list');
        $this->assertExitSuccess();

        $this->get('/.well-known/oauth-authorization-server');
        $this->assertResponseCode(200);
    }

    public function testConnectingTwiceKeepsTheNames(): void
    {
        $plugin = new OAuthServerPlugin();
        $plugin->routes(Router::createRouteBuilder('/'));
        $plugin->routes(Router::createRouteBuilder('/'));

        $this->assertSame('/oauth/token', Router::url(['_name' => 'oauth.token']));
        $this->assertSame('/oauth/connections', Router::url(['_name' => 'oauth.connections']));
        $this->assertSame('/.well-known/oauth-authorization-server', Router::url(['_name' => 'oauth.metadata']));
    }

    public function testANameTheApplicationTookIsLeftToIt(): void
    {
        $builder = Router::createRouteBuilder('/');
        $builder->connect('/mine', ['controller' => 'Pages', 'action' => 'login'], ['_name' => 'oauth.token']);

        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));

        $this->assertSame('/mine', Router::url(['_name' => 'oauth.token']));
        $this->assertSame('/oauth/authorize', Router::url(['_name' => 'oauth.authorize']));
        $params = Router::parseRequest(new ServerRequest([
            'url' => '/oauth/token',
            'environment' => ['REQUEST_METHOD' => 'POST'],
        ]));
        $this->assertSame('CakeDC/OAuthServer', $params['plugin']);
        $this->assertSame('token', $params['action']);
    }

    public function testTwoRequestsInOneTestReachTheAdminPages(): void
    {
        $this->enableAdmin();
        foreach (['first', 'second'] as $request) {
            $this->get('/oauth/admin/clients');

            // Nobody is signed in: the controller sends the visitor to the login.
            $this->assertResponseCode(302, $request);
            $this->assertHeader('Location', '/login?redirect=%2Foauth%2Fadmin%2Fclients', $request);
        }
    }

    public function testConnectingTwiceKeepsTheAdminNames(): void
    {
        $this->enableAdmin();
        $plugin = new OAuthServerPlugin();
        $plugin->routes(Router::createRouteBuilder('/'));
        $plugin->routes(Router::createRouteBuilder('/'));

        $id = '0b5b2a3e-1f6d-4c1e-9a55-3f1f2a8d4c7e';
        $this->assertSame('/oauth/admin/clients', Router::url(['_name' => 'oauth.admin.clients']));
        $this->assertSame('/oauth/admin/clients/new', Router::url(['_name' => 'oauth.admin.clients.add']));
        $this->assertSame(
            '/oauth/admin/clients/' . $id . '/revoke',
            Router::url(['_name' => 'oauth.admin.clients.revoke', 'id' => $id]),
        );
    }

    public function testAnAdminNameTheApplicationTookIsLeftToIt(): void
    {
        $this->enableAdmin();
        $builder = Router::createRouteBuilder('/');
        $builder->connect(
            '/mine',
            ['controller' => 'Pages', 'action' => 'login'],
            ['_name' => 'oauth.admin.clients.view'],
        );

        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));

        $id = '0b5b2a3e-1f6d-4c1e-9a55-3f1f2a8d4c7e';
        $this->assertSame('/mine', Router::url(['_name' => 'oauth.admin.clients.view']));
        $this->assertSame(
            '/oauth/admin/clients/' . $id . '/edit',
            Router::url(['_name' => 'oauth.admin.clients.edit', 'id' => $id]),
        );
        $params = Router::parseRequest(new ServerRequest(['url' => '/oauth/admin/clients/' . $id]));
        $this->assertSame('OAuthClients', $params['controller']);
        $this->assertSame('view', $params['action']);
        $this->assertSame([$id], $params['pass']);
    }
}

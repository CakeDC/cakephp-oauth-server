<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase;

use Cake\Http\ServerRequest;
use Cake\Routing\Router;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use CakeDC\OAuthServer\Test\Support\ConsoleTestTrait;
use CakeDC\OAuthServer\Test\Support\Fixtures;

/**
 * CakePHP 4 connects the routes again for every request and command of a test, on top of those already there, and
 * refuses a name that exists. An application that installs the plugin must not notice.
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
        Router::reload();
    }

    protected function tearDown(): void
    {
        Router::reload();
        OAuthServer::reset();
        parent::tearDown();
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
}

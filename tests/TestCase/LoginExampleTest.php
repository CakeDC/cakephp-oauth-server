<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase;

use Authentication\AuthenticationServiceInterface;
use Authentication\Authenticator\Result;
use Authentication\Identifier\IdentifierFactory;
use Cake\Http\ServerRequest;
use Cake\Routing\RouteBuilder;
use Cake\Routing\Router;
use Cake\TestSuite\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Runs the authentication service the documentation shows, on the installed version of cakephp/authentication.
 */
class LoginExampleTest extends TestCase
{
    protected array $fixtures = ['plugin.CakeDC/OAuthServer.Users'];

    /**
     * @return array<string, array{string, string}>
     */
    public static function examples(): array
    {
        $cases = [];
        foreach (['installation.md', 'protecting-apis.md'] as $page) {
            $cases[$page . ' at the root'] = [$page, ''];
            $cases[$page . ' in a subdirectory'] = [$page, '/app'];
        }

        return $cases;
    }

    #[DataProvider('examples')]
    public function testTheFormReadsTheCredentialsAtTheLoginOnly(string $page, string $base): void
    {
        // The users of the fixture have no password: "not found" means the form was read and the person looked up,
        // and FAILURE_OTHER that the URL of the request was not taken for the login.
        $this->assertSame(Result::FAILURE_IDENTITY_NOT_FOUND, $this->post($page, $base, '/users/login'));
        $this->assertSame(Result::FAILURE_OTHER, $this->post($page, $base, '/elsewhere'));
    }

    private function post(string $page, string $base, string $path): string
    {
        Router::reload();
        Router::createRouteBuilder('/')->scope('/', function (RouteBuilder $routes): void {
            $routes->connect('/users/login', ['controller' => 'Users', 'action' => 'login']);
            $routes->connect('/elsewhere', ['controller' => 'Pages', 'action' => 'display']);
        });
        $request = new ServerRequest([
            'url' => $path,
            'base' => $base,
            'environment' => ['REQUEST_METHOD' => 'POST'],
            'post' => ['email' => 'ada@example.com', 'password' => 'secret'],
        ]);
        $request = $request->withAttribute('params', Router::parseRequest($request));
        Router::setRequest($request);

        return $this->service($page)->authenticate($request)->getStatus();
    }

    private function service(string $page): AuthenticationServiceInterface
    {
        $docs = (string)file_get_contents(dirname(__DIR__, 2) . '/docs/' . $page);
        $found = preg_match('/^ *\$login = \[.*?^ *return \$service;$/ms', $docs, $matches);
        $this->assertSame(1, $found, $page . ' has no example');
        $code = $matches[0];
        if (!class_exists(IdentifierFactory::class)) {
            // The change the page asks for on cakephp/authentication 3.3.
            $this->assertStringContainsString("`'loginUrl' => Router::url(\$login)`", $docs);
            $code = str_replace("'loginUrl' => \$login", "'loginUrl' => Router::url(\$login)", $code);
        }
        $file = (string)tempnam(sys_get_temp_dir(), 'login');
        file_put_contents($file, "<?php\nuse Authentication\\AuthenticationService;\nuse Cake\\Routing\\Router;\n" . $code);
        try {
            return include $file;
        } finally {
            unlink($file);
        }
    }
}

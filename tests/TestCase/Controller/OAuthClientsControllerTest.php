<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Controller;

use ArrayObject;
use Cake\Core\Configure;
use Cake\Event\EventInterface;
use Cake\Event\EventManager;
use Cake\Http\ResponseFactory;
use Cake\Http\ServerRequest;
use Cake\Http\StreamFactory;
use Cake\Log\Engine\ArrayLog;
use Cake\Log\Log;
use Cake\ORM\Table;
use Cake\Routing\Exception\MissingRouteException;
use Cake\Routing\Router;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use Cake\Utility\Hash;
use Cake\View\View;
use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Client\GrantType;
use CakeDC\OAuth\Server\Event\ClientRegistered;
use CakeDC\OAuth\Server\Event\ClientRevoked;
use CakeDC\OAuth\Server\Event\ClientSecretRegenerated;
use CakeDC\OAuth\Server\Event\ClientUpdated;
use CakeDC\OAuth\Server\Event\TokenRevoked;
use CakeDC\OAuth\Server\Exception\InvalidClientException;
use CakeDC\OAuth\Server\Exception\OAuthException;
use CakeDC\OAuth\Server\Http\HttpResponder;
use CakeDC\OAuthServer\Controller\OAuthClientsController;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\Test\Support\Fixtures;
use CakeDC\OAuthServer\Test\Support\Routed;
use CakeDC\OAuthServer\Test\Support\TableNames;
use CakeDC\OAuthServer\View\PageCsp;
use DateTimeImmutable;
use DOMDocument;
use DOMElement;
use DOMXPath;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionMethod;
use RuntimeException;

/**
 * The client admin pages: no routes unless enabled, then only for the people `OAuthServer.admin.canManage` accepts,
 * asked on every request, with the page headers on every answer.
 */
class OAuthClientsControllerTest extends TestCase
{
    use IntegrationTestTrait;

    private const CLIENT_ID = '0b5b2a3e-1f6d-4c1e-9a55-3f1f2a8d4c7e';

    /**
     * Where a new client's credentials wait for the credentials page.
     */
    private const CREDENTIALS_KEY = 'OAuthServer.admin.credentials';

    protected array $fixtures = Fixtures::ALL;

    private string $settings = '';

    private mixed $appBase = null;

    protected function setUp(): void
    {
        parent::setUp();
        $this->settings = serialize(Configure::read('OAuthServer'));
        $this->appBase = Configure::read('App.base');
        Log::setConfig('oauth_capture', ['className' => ArrayLog::class, 'scopes' => ['oauth']]);
        OAuthServer::reset();
    }

    protected function tearDown(): void
    {
        Configure::write('OAuthServer', unserialize($this->settings));
        Configure::write('App.base', $this->appBase);
        Log::drop('oauth_capture');
        OAuthServer::reset();
        parent::tearDown();
    }

    /**
     * Turns the admin pages on.
     *
     * @param callable|null $canManage Who may use them.
     * @param array<string, mixed> $settings More `OAuthServer.admin` settings.
     * @return void
     */
    private function enableAdmin(?callable $canManage, array $settings = []): void
    {
        Configure::write('OAuthServer.admin', ['enabled' => true, 'canManage' => $canManage] + $settings);
        OAuthServer::reset();
    }

    /**
     * Only the administrators of the users table (Ada).
     *
     * @return void
     */
    private function enableAdminForAdministrators(): void
    {
        $this->enableAdmin(fn(mixed $identity): bool => $identity['role'] === 'admin');
    }

    private function signIn(int $id = 1): void
    {
        $this->session(['Auth' => ['id' => $id]]);
    }

    /**
     * What the `oauth` scope received.
     */
    private function logged(): string
    {
        $engine = Log::engine('oauth_capture');
        $this->assertInstanceOf(ArrayLog::class, $engine);

        return implode("\n", $engine->read());
    }

    private function clientCount(): int
    {
        return $this->fetchTable('CakeDC/OAuthServer.OauthClients')->find()->count();
    }

    private function coreCsp(): string
    {
        return (new HttpResponder(new ResponseFactory(), new StreamFactory()))
            ->page('')
            ->getHeaderLine('Content-Security-Policy');
    }

    /**
     * The headers of every admin answer, with $csp as its Content-Security-Policy.
     *
     * @param string $context What was requested, for the failure message.
     * @param string|null $csp The expected policy; the core's when null.
     * @return void
     */
    private function assertAdminHeaders(string $context, ?string $csp = null): void
    {
        $this->assertHeader('Cache-Control', 'no-store', $context);
        $this->assertHeader('X-Frame-Options', 'DENY', $context);
        $this->assertHeader('Referrer-Policy', 'no-referrer', $context);
        $this->assertHeader('X-Content-Type-Options', 'nosniff', $context);
        $this->assertHeader('Content-Security-Policy', $csp ?? $this->coreCsp(), $context);
        $this->assertStringNotContainsString(
            'script-src',
            $this->_response->getHeaderLine('Content-Security-Policy'),
            $context,
        );
    }

    /**
     * Every admin path below $prefix, with the template of the route that serves it.
     *
     * @param string $prefix The route prefix.
     * @return array<string, string> Templates by path.
     */
    private static function adminPaths(string $prefix): array
    {
        $paths = [
            $prefix . '/admin/clients' => $prefix . '/admin/clients',
            $prefix . '/admin/clients/new' => $prefix . '/admin/clients/new',
            $prefix . '/admin/clients/credentials' => $prefix . '/admin/clients/credentials',
        ];
        foreach (['', '/edit', '/secret', '/revoke', '/sessions'] as $suffix) {
            $paths[$prefix . '/admin/clients/' . self::CLIENT_ID . $suffix] = $prefix . '/admin/clients/{id}' . $suffix;
        }

        return $paths;
    }

    public function testThereAreNoRoutesWhenDisabled(): void
    {
        $settings = [
            'by default' => null,
            'when switched off' => ['enabled' => false, 'canManage' => fn(): bool => true],
            'when enabled is not a bool' => ['enabled' => 'yes', 'canManage' => fn(): bool => true],
        ];
        foreach ($settings as $case => $admin) {
            Configure::write('OAuthServer.admin', $admin);
            OAuthServer::reset();
            $this->signIn();
            $this->get('/oauth/admin/clients');
            $this->assertResponseCode(404, $case);

            Router::reload();
            (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));
            try {
                Router::url(['_name' => 'oauth.admin.clients']);
                $this->fail('A route is named oauth.admin.clients ' . $case);
            } catch (MissingRouteException) {
                // No route: expected.
            }
        }
    }

    public function testAnonymousVisitGoesToTheLogin(): void
    {
        $asked = 0;
        $this->enableAdmin(function () use (&$asked): bool {
            $asked++;

            return true;
        });

        $this->get('/oauth/admin/clients?status=revoked');
        $this->assertResponseCode(302);
        $this->assertHeader('Location', '/login?redirect=%2Foauth%2Fadmin%2Fclients%3Fstatus%3Drevoked');

        // Under a base path the login URL carries it once; the return URL stays application-relative.
        Configure::write('App.base', '/app');
        $this->enableCsrfToken();
        $this->post('/oauth/admin/clients/' . self::CLIENT_ID . '/revoke');
        $this->assertResponseCode(302);
        $this->assertHeader(
            'Location',
            '/app/login?redirect=%2Foauth%2Fadmin%2Fclients%2F' . self::CLIENT_ID . '%2Frevoke',
        );
        $this->assertSame(0, $asked, 'canManage is only asked about a person.');
    }

    public function testAPersonTheUserProviderDoesNotFindGoesToTheLogin(): void
    {
        $this->enableAdmin(fn(): bool => true);
        // Mallory is inactive: the active finder does not return her, whatever the session holds.
        $this->signIn(3);

        $this->get('/oauth/admin/clients');

        $this->assertResponseCode(302);
        $this->assertHeader('Location', '/login?redirect=%2Foauth%2Fadmin%2Fclients');
    }

    public function testAPersonCanManageRefusesGets403(): void
    {
        $this->enableAdminForAdministrators();
        $this->signIn(2);

        $this->get('/oauth/admin/clients');

        $this->assertResponseCode(403);
        $this->assertResponseContains('You are not allowed to manage OAuth clients.');
        // A refusal is canManage doing its job, not an error.
        $this->assertSame('', $this->logged());

        $this->signIn(1);
        $this->get('/oauth/admin/clients');
        $this->assertResponseOk();
    }

    public function testAPostIsCheckedToo(): void
    {
        $this->enableAdmin(fn(): bool => true);
        $this->signIn();
        $this->get('/oauth/admin/clients');
        $this->assertResponseOk();
        $before = $this->clientCount();

        // The permission is removed between the form and its submission.
        $this->enableAdmin(fn(): bool => false);
        $this->signIn();
        $this->enableCsrfToken();
        $this->post('/oauth/admin/clients/new', [
            'name' => 'Sneaky',
            'kind' => 'web',
            'redirect_uris' => ['https://sneaky.example/cb'],
        ]);

        $this->assertResponseCode(403);
        $this->assertSame($before, $this->clientCount());
    }

    public function testAPostWithoutCsrfProtectionIs403(): void
    {
        $this->enableAdmin(fn(): bool => true);
        $before = $this->clientCount();
        // A host whose CSRF middleware skips the request, and one without that middleware.
        foreach (['skip', 'none'] as $mode) {
            Configure::write('TestApp.csrf', $mode);
            $this->signIn();
            $this->get('/oauth/admin/clients');
            $this->assertResponseOk($mode . ': a GET changes nothing and needs no CSRF token');
            $this->assertAdminHeaders($mode . ' GET');

            $this->signIn();
            $this->post('/oauth/admin/clients/new', [
                'name' => 'Forged',
                'kind' => 'web',
                'redirect_uris' => ['https://forged.example/cb'],
            ]);
            $this->assertResponseCode(403, $mode);
            $this->assertResponseContains('You are not allowed to manage OAuth clients.');
            $this->assertAdminHeaders($mode . ' POST');
            $this->assertSame($before, $this->clientCount());
            $this->assertStringContainsString(
                "The OAuth client admin pages need CakePHP's CSRF middleware on their routes",
                $this->logged(),
            );
            $this->assertStringContainsString('POST /oauth/admin/clients/new', $this->logged());
        }
    }

    public function testAPostThatWentThroughTheCsrfCheckReachesTheAction(): void
    {
        $this->enableAdmin(fn(): bool => true);
        $this->signIn();
        $this->enableCsrfToken();

        $this->post('/oauth/admin/clients', ['q' => 'x']);

        // The list has no POST of its own: the request got past the gate, to the action.
        $this->assertResponseOk();
        $this->assertSame('', $this->logged());
    }

    /**
     * @return array<string, array{callable|null, list<string>}>
     */
    public static function brokenCanManage(): array
    {
        return [
            'it throws' => [
                static fn(): bool => throw new RuntimeException('The roles table is gone.'),
                ['canManage threw', RuntimeException::class, 'The roles table is gone.'],
            ],
            'it returns an int' => [static fn(): int => 1, ['canManage returned int']],
            'it returns a string' => [static fn(): string => 'yes', ['canManage returned string']],
            'it returns null' => [static fn(): mixed => null, ['canManage returned null']],
            'it is not set' => [null, ['OAuthServer.admin.canManage is not set']],
        ];
    }

    /**
     * @param callable|null $canManage The setting.
     * @param list<string> $logged What the log entry says.
     * @return void
     */
    #[DataProvider('brokenCanManage')]
    public function testCanManageThatThrowsOrReturnsANonBoolIs403AndLogged(?callable $canManage, array $logged): void
    {
        $this->enableAdmin($canManage);
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseCode(403);
        $this->assertResponseContains('You are not allowed to manage OAuth clients.');
        $log = $this->logged();
        foreach ($logged as $text) {
            $this->assertStringContainsString($text, $log);
        }
        $this->assertStringContainsString('/oauth/admin/clients', $log);
    }

    public function testCanManageGetsThePersonAndTheRequest(): void
    {
        $seen = [];
        $this->enableAdmin(function (mixed $identity, mixed $request) use (&$seen): bool {
            $seen[] = [$identity, $request];

            return true;
        });
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseOk();
        $this->assertCount(1, $seen);
        [$identity, $request] = $seen[0];
        $this->assertSame(1, $identity['id']);
        $this->assertInstanceOf(ServerRequest::class, $request);
        $this->assertSame('index', $request->getParam('action'));
    }

    public function testCanManageSeesThePersonAsStoredNotAsTheSessionHasIt(): void
    {
        $this->enableAdminForAdministrators();
        // Grace is an editor; the session claiming otherwise changes nothing.
        $this->session(['Auth' => ['id' => 2, 'role' => 'admin']]);

        $this->get('/oauth/admin/clients');

        $this->assertResponseCode(403);
    }

    public function testEveryResponseHasTheAdminHeaders(): void
    {
        $this->enableAdminForAdministrators();

        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(302);
        $this->assertAdminHeaders('302 to the login');

        $this->signIn();
        $this->get('/oauth/admin/clients');
        $this->assertResponseOk();
        $this->assertAdminHeaders('200');

        $this->signIn(2);
        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(403);
        $this->assertAdminHeaders('403 from canManage');

        $this->enableAdmin(fn(): bool => throw new RuntimeException('boom'));
        $this->signIn();
        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(403);
        $this->assertAdminHeaders('403 from a canManage that throws');

        // A broken configuration: the same 503 as the other pages, logged.
        Configure::write('OAuthServer.consent', ['typo' => true]);
        OAuthServer::reset();
        $this->signIn();
        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(503);
        $this->assertResponseContains('The authorization service is not available right now. Try again later.');
        $this->assertAdminHeaders('503');
        $this->assertStringContainsString('/oauth/admin/clients', $this->logged());
    }

    public function testABrokenAdminSectionStillConnectsTheRoutesAndAnswers503(): void
    {
        // Enabled, but canManage is not callable: the server is not built, so every endpoint answers 503.
        Configure::write('OAuthServer.admin', ['enabled' => true, 'canManage' => 'not callable']);
        OAuthServer::reset();
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseCode(503);
        $this->assertAdminHeaders('503 with a broken admin section');
        $this->assertStringContainsString('OAuthServer.admin.canManage', $this->logged());
    }

    public function testThePluginLayoutByDefault(): void
    {
        $this->enableAdminForAdministrators();
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseOk();
        $this->assertResponseContains('<title>OAuth clients</title>');
        $this->assertResponseContains('<main>');
        $this->assertAdminHeaders('the plugin layout');
    }

    public function testTheApplicationLayoutGetsTheRelaxedCsp(): void
    {
        $this->enableAdmin(fn(mixed $identity): bool => $identity['role'] === 'admin', ['layout' => 'raw_title']);
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseOk();
        $this->assertResponseContains('<html><head><title>OAuth clients</title></head>');
        $this->assertResponseNotContains('<main>');
        $csp = PageCsp::forLayout('raw_title');
        $this->assertNotNull($csp);
        $this->assertNotSame($this->coreCsp(), $csp);
        $this->assertAdminHeaders('the application layout', $csp);

        // The refusals carry the same policy.
        $this->signIn(2);
        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(403);
        $this->assertAdminHeaders('403 with the application layout', $csp);
    }

    public function testNoLayout(): void
    {
        $this->enableAdmin(fn(mixed $identity): bool => $identity['role'] === 'admin', ['layout' => false]);
        $this->signIn();

        $this->get('/oauth/admin/clients');

        $this->assertResponseOk();
        $this->assertResponseNotContains('<html');
        $this->assertResponseContains('OAuth clients');
        $this->assertAdminHeaders('no layout');
    }

    public function testTheRoutesFollowACustomRoutePrefix(): void
    {
        Configure::write('OAuthServer.routePrefix', '/auth');
        $this->enableAdminForAdministrators();
        $this->signIn();

        $this->get('/auth/admin/clients');
        $this->assertResponseOk();
        $this->assertAdminHeaders('/auth');

        $this->get('/oauth/admin/clients');
        $this->assertResponseCode(404);

        $this->assertSame('/auth/admin/clients', Router::url(['_name' => 'oauth.admin.clients']));
        $this->assertSame(
            '/auth/admin/clients/' . self::CLIENT_ID . '/edit',
            Router::url(['_name' => 'oauth.admin.clients.edit', 'id' => self::CLIENT_ID]),
        );
    }

    public function testTheIdMustBeAUuid(): void
    {
        $this->enableAdminForAdministrators();
        Router::reload();
        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));
        $parse = fn(string $path): array => Router::getRouteCollection()->parseRequest(new ServerRequest([
            'url' => $path,
            'environment' => ['REQUEST_METHOD' => 'GET'],
        ]));

        $params = $parse('/oauth/admin/clients/' . strtoupper(self::CLIENT_ID) . '/edit');
        $this->assertSame('OAuthClients', $params['controller']);
        $this->assertSame('edit', $params['action']);
        $this->assertSame([strtoupper(self::CLIENT_ID)], $params['pass']);

        $notUuids = ['/oauth/admin/clients/not-a-uuid', '/oauth/admin/clients/1/edit', '/oauth/admin/clients/x/secret'];
        foreach ($notUuids as $path) {
            try {
                $parse($path);
                $this->fail('Routed: ' . $path);
            } catch (MissingRouteException) {
                // Expected.
            }
        }
    }

    public function testEveryAdminPathAcceptsGetAndPost(): void
    {
        $this->enableAdminForAdministrators();
        Router::reload();
        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));

        foreach (array_keys(self::adminPaths('/oauth')) as $path) {
            foreach (['GET', 'POST'] as $method) {
                $params = Router::getRouteCollection()->parseRequest(new ServerRequest([
                    'url' => $path,
                    'environment' => ['REQUEST_METHOD' => $method],
                ]));
                $this->assertSame('CakeDC/OAuthServer', $params['plugin'], $method . ' ' . $path);
                $this->assertSame('OAuthClients', $params['controller'], $method . ' ' . $path);
            }
        }
    }

    public function testTheRbacRulesDoNotLetAnyoneIn(): void
    {
        foreach (OAuthServer::rbacPermissions() as $rule) {
            // Only the OAuth endpoints, named one by one: never the admin controller, never a wildcard.
            $this->assertSame('OAuth', $rule['controller']);
            $this->assertIsArray($rule['action']);
            $this->assertNotContains('*', $rule['action']);
        }
    }

    public function testCsrfIsNeverSkippedOnAdminPaths(): void
    {
        $bearer = 'test_at_' . str_repeat('x', 43);
        $configurations = [
            // The default prefix, and token paths that do not reach it.
            ['/oauth', null],
            // Token paths that cover every route, the admin pages included.
            ['/oauth', ['/']],
            // A custom prefix, and a resource whose token paths are that prefix.
            ['/auth', ['/auth']],
        ];
        foreach ($configurations as [$prefix, $tokenPaths]) {
            Configure::write('OAuthServer.routePrefix', $prefix);
            Configure::write('OAuthServer.tokenPaths', $tokenPaths);
            $this->enableAdminForAdministrators();
            foreach (self::adminPaths($prefix) as $path => $template) {
                foreach (['GET', 'POST'] as $method) {
                    foreach ([null, $bearer] as $token) {
                        $environment = ['REQUEST_METHOD' => $method];
                        if ($token !== null) {
                            $environment['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
                        }
                        $request = Routed::request($path, $template, ['environment' => $environment]);
                        $this->assertFalse(OAuthServer::csrfSkip($request), sprintf(
                            '%s %s, %s, token paths %s',
                            $method,
                            $path,
                            $token === null ? 'no token' : 'a bearer token',
                            json_encode($tokenPaths),
                        ));
                    }
                }
            }
        }
    }

    public function testAdminPathsAreSessionPagesOnlyWhileThePagesAreOn(): void
    {
        $bearer = 'test_at_' . str_repeat('x', 43);
        // An application's own routes below {prefix}/admin, inside the token paths of a resource.
        Configure::write('OAuthServer.routePrefix', '/auth');
        Configure::write('OAuthServer.tokenPaths', ['/auth']);
        $paths = [
            '/auth/admin/x' => '/auth/admin/x',
            '/auth/admin' => '/auth/admin',
            '/auth/admin/clients' => '/auth/admin/clients',
            '/auth/admin/clients/' . self::CLIENT_ID => '/auth/admin/clients/{id}',
        ];
        $skipped = function (string $path, string $template, ?string $token): bool {
            $environment = ['REQUEST_METHOD' => 'POST'];
            if ($token !== null) {
                $environment['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
            }

            return OAuthServer::csrfSkip(Routed::request($path, $template, ['environment' => $environment]));
        };

        // Off: nothing below {prefix}/admin is the plugin's, so it is skipped as in 2.0.
        foreach ([null, ['enabled' => false, 'canManage' => fn(): bool => true]] as $admin) {
            Configure::write('OAuthServer.admin', $admin);
            OAuthServer::reset();
            foreach ($paths as $path => $template) {
                foreach ([null, $bearer] as $token) {
                    $this->assertTrue($skipped($path, $template, $token), sprintf(
                        'admin %s, %s, %s',
                        json_encode($admin === null ? null : $admin['enabled']),
                        $path,
                        $token === null ? 'no token' : 'a bearer token',
                    ));
                }
            }
        }

        // On: only the client pages, {prefix}/admin/clients and below, are session pages.
        $this->enableAdminForAdministrators();
        foreach ($paths as $path => $template) {
            $isClientPage = str_starts_with($path, '/auth/admin/clients');
            foreach ([null, $bearer] as $token) {
                $this->assertSame(!$isClientPage, $skipped($path, $template, $token), sprintf(
                    'admin on, %s, %s',
                    $path,
                    $token === null ? 'no token' : 'a bearer token',
                ));
            }
        }
    }

    public function testTheAdminFormsNeedTheApplicationCsrfToken(): void
    {
        $this->enableAdminForAdministrators();
        // Even where a resource's token paths cover every route.
        Configure::write('OAuthServer.tokenPaths', ['/']);
        $before = $this->clientCount();

        $this->signIn();
        $this->post('/oauth/admin/clients/new', ['name' => 'Forged']);
        $this->assertResponseCode(403);
        $this->assertResponseContains('Missing or incorrect CSRF cookie type.');

        $this->signIn();
        $this->configRequest(['headers' => ['Authorization' => 'Bearer test_at_' . str_repeat('x', 43)]]);
        $this->post('/oauth/admin/clients/new', ['name' => 'Forged']);
        $this->assertResponseCode(403);
        $this->assertResponseContains('Missing or incorrect CSRF cookie type.');

        $this->assertSame($before, $this->clientCount());
    }

    /**
     * Saves a client.
     *
     * @param string $name Its name.
     * @param \CakeDC\OAuth\Server\Client\ClientType $type How it came to exist.
     * @param string $created When, as a date time string (UTC).
     * @param string|null $revoked When it was revoked, if so.
     * @param string|null $clientId Its client_id; made up when null.
     * @return \CakeDC\OAuth\Server\Client\Client
     */
    private function addClient(
        string $name,
        ClientType $type = ClientType::Registered,
        string $created = '2026-01-01 10:00:00',
        ?string $revoked = null,
        ?string $clientId = null,
    ): Client {
        static $n = 0;
        $n++;
        $client = new Client(
            id: sprintf('00000000-0000-4000-8000-%012d', $n),
            clientId: $clientId ?? sprintf('11111111-1111-4111-8111-%012d', $n),
            type: $type,
            applicationType: ApplicationType::Web,
            name: $name,
            redirectUris: ['https://app.example/cb'],
            grantTypes: ['authorization_code'],
            authMethod: ClientAuthMethod::None,
            createdAt: new DateTimeImmutable($created . ' UTC'),
            revokedAt: $revoked === null ? null : new DateTimeImmutable($revoked . ' UTC'),
        );
        (new OrmStorage())->saveClient($client);

        return $client;
    }

    private function listAs(string $query = ''): string
    {
        $this->enableAdmin(fn(): bool => true);
        $this->signIn();
        $this->get('/oauth/admin/clients' . $query);
        $this->assertResponseOk();

        return (string)$this->_response->getBody();
    }

    /**
     * The names in the rows of the list, in order.
     *
     * @param string $html The page.
     * @return list<string>
     */
    private static function rowNames(string $html): array
    {
        preg_match_all('/<td class="client-name">(.*?)<\/td>/s', $html, $m);

        return array_map(fn(string $v): string => trim(html_entity_decode(strip_tags($v))), $m[1]);
    }

    public function testThePagesAreOffWhenDisabledEvenIfRoutedAnotherWay(): void
    {
        $asked = 0;
        Configure::write('OAuthServer.admin', ['enabled' => false, 'canManage' => function () use (&$asked): bool {
            $asked++;

            return true;
        }]);
        OAuthServer::reset();
        // The test application routes the controller by hand (see its Application::routes()).
        $this->signIn();

        $this->get('/clients-by-hand');

        $this->assertResponseCode(404);
        $this->assertSame(0, $asked);

        // Control: enabled, the same route does reach the controller.
        $this->enableAdmin(fn(): bool => true);
        $this->signIn();
        $this->get('/clients-by-hand');
        $this->assertResponseOk();
    }

    public function testTheListShowsEveryKindOfClient(): void
    {
        $this->addClient('Reports tool', ClientType::Registered);
        $this->addClient('Self made', ClientType::Dynamic);
        $this->addClient('Doc client', ClientType::MetadataDocument);

        $html = $this->listAs();

        $this->assertEqualsCanonicalizing(['Reports tool', 'Self made', 'Doc client'], self::rowNames($html));
        $this->assertStringContainsString('Manual', $html);
        $this->assertStringContainsString('Self-registered', $html);
        $this->assertStringContainsString('Metadata document', $html);
        $this->assertStringContainsString('Active', $html);
        $this->assertStringContainsString('/oauth/admin/clients/new', $html);
        $this->assertStringNotContainsString('<script', $html);
    }

    public function testActiveClientsByDefaultNewestFirst(): void
    {
        $this->addClient('Oldest', created: '2026-01-01 10:00:00');
        $this->addClient('Newest', created: '2026-03-01 10:00:00');
        $this->addClient('Middle', created: '2026-02-01 10:00:00');
        $this->addClient('Gone', created: '2026-04-01 10:00:00', revoked: '2026-04-02 10:00:00');

        $html = $this->listAs();

        $this->assertSame(['Newest', 'Middle', 'Oldest'], self::rowNames($html));
    }

    public function testFilterByOriginAndStatus(): void
    {
        $this->addClient('Manual one', ClientType::Registered, '2026-01-05 10:00:00');
        $this->addClient('Dynamic one', ClientType::Dynamic, '2026-01-04 10:00:00');
        $this->addClient('Doc one', ClientType::MetadataDocument, '2026-01-03 10:00:00');
        $this->addClient('Revoked manual', ClientType::Registered, '2026-01-02 10:00:00', '2026-02-01 10:00:00');

        $this->assertSame(['Manual one'], self::rowNames($this->listAs('?origin=manual')));
        $this->assertSame(['Dynamic one'], self::rowNames($this->listAs('?origin=dynamic')));
        $this->assertSame(['Doc one'], self::rowNames($this->listAs('?origin=metadata')));
        $this->assertSame(['Revoked manual'], self::rowNames($this->listAs('?status=revoked')));
        $this->assertSame(
            ['Manual one', 'Dynamic one', 'Doc one', 'Revoked manual'],
            self::rowNames($this->listAs('?status=all')),
        );
        $this->assertSame(['Revoked manual'], self::rowNames($this->listAs('?status=all&origin=manual&q=revoked')));
        $this->assertStringContainsString('Revoked', $this->listAs('?status=revoked'));
    }

    public function testSearchByNameOrExactClientId(): void
    {
        $this->addClient('Billing portal', clientId: 'aaaaaaaa-1111-4111-8111-000000000001');
        $this->addClient('Reports', clientId: 'aaaaaaaa-1111-4111-8111-000000000002');
        $this->addClient('100% sure_thing');
        $this->addClient('1000 surexthing');

        $this->assertSame(['Billing portal'], self::rowNames($this->listAs('?q=billing')));
        $this->assertSame(['Billing portal'], self::rowNames($this->listAs('?q=BILLING+Port')));
        $this->assertSame(['Reports'], self::rowNames($this->listAs('?q=aaaaaaaa-1111-4111-8111-000000000002')));
        // Only the whole client_id matches, not a piece of it.
        $this->assertSame([], self::rowNames($this->listAs('?q=aaaaaaaa-1111')));
        // % and _ are the user's own characters, not wildcards.
        $this->assertSame(['100% sure_thing'], self::rowNames($this->listAs('?q=' . rawurlencode('0% sure_t'))));
        $this->assertSame(['100% sure_thing'], self::rowNames($this->listAs('?q=' . rawurlencode('%'))));
        $this->assertSame(['100% sure_thing'], self::rowNames($this->listAs('?q=' . rawurlencode('_'))));
    }

    public function testSearchFindsTheLongestMetadataDocumentClientId(): void
    {
        // A metadata document client_id may be up to 2048 characters, as the core resolves them.
        $long = 'https://claude.example/' . str_repeat('a', 2048 - strlen('https://claude.example/') - 5) . '.json';
        $this->assertSame(2048, strlen($long));
        $this->addClient('Long document', ClientType::MetadataDocument, clientId: $long);
        $this->addClient('Other', ClientType::MetadataDocument, clientId: substr($long, 0, 2047));

        $html = $this->listAs('?q=' . rawurlencode($long) . '&origin=metadata');

        $this->assertSame(['Long document'], self::rowNames($html));
        $this->assertSame($long, $this->viewVariable('filters')['q']);
        $search = self::elements($html, '//input[@name="q"]');
        $this->assertCount(1, $search);
        $this->assertSame($long, $search[0]->getAttribute('value'));
        $this->assertSame('2048', $search[0]->getAttribute('maxlength'));
    }

    public function testTwentyFivePerPage(): void
    {
        for ($i = 1; $i <= 26; $i++) {
            $this->addClient(sprintf('Client %02d', $i), created: sprintf('2026-01-%02d 10:00:00', $i));
        }

        $page1 = $this->listAs();
        $this->assertCount(25, self::rowNames($page1));
        $this->assertStringContainsString('page=2', $page1);
        $this->assertStringNotContainsString('Client 01<', $page1);

        $page2 = $this->listAs('?page=2');
        $this->assertSame(['Client 01'], self::rowNames($page2));

        // Out of range: the last page; nonsense: the first.
        $this->assertSame(['Client 01'], self::rowNames($this->listAs('?page=99')));
        $this->assertCount(25, self::rowNames($this->listAs('?page=abc')));
        $this->assertCount(25, self::rowNames($this->listAs('?page=-3')));
    }

    public function testTheFullClientIdIsSelectable(): void
    {
        $client = $this->addClient('Reports');

        $html = $this->listAs();

        $this->assertMatchesRegularExpression(
            '/<input[^>]*readonly[^>]*value="' . preg_quote($client->clientId, '/') . '"|<input[^>]*value="'
            . preg_quote($client->clientId, '/') . '"[^>]*readonly/',
            $html,
        );
    }

    public function testNamesAreEscaped(): void
    {
        $this->addClient('<b>Bold</b> & "q"');

        $html = $this->listAs();

        $this->assertStringNotContainsString('<b>Bold</b>', $html);
        $this->assertStringContainsString('&lt;b&gt;Bold&lt;/b&gt;', $html);
    }

    public function testUnknownFilterValuesFallBackToTheDefaults(): void
    {
        $this->addClient('Live');
        $this->addClient('Gone', revoked: '2026-02-01 10:00:00');

        $html = $this->listAs('?origin=bogus&status=bogus&q[]=x');

        $this->assertSame(['Live'], self::rowNames($html));
    }

    /**
     * Posts the new client form as Ada, an administrator, with the CSRF token.
     *
     * @param array<string, mixed> $data The form.
     * @return void
     */
    private function postNewClient(array $data): void
    {
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();
        $this->post('/oauth/admin/clients/new', $data);
    }

    /**
     * What the last request left in the session.
     *
     * Read from `$_SESSION`, as Cake's session assertions do: the request closed its session, and reading that
     * again on the command line would start it afresh, empty.
     *
     * @return array<mixed>
     */
    private static function sessionData(): array
    {
        return isset($_SESSION) && is_array($_SESSION) ? $_SESSION : [];
    }

    /**
     * The next request carries the session as the last one left it, as the browser's session cookie would.
     *
     * @return void
     */
    private function keepSession(): void
    {
        $this->_session = self::sessionData();
    }

    /**
     * The credentials the last request left in the session.
     *
     * @return array<string, mixed>
     */
    private function storedCredentials(): array
    {
        $credentials = Hash::get(self::sessionData(), self::CREDENTIALS_KEY);
        $this->assertIsArray($credentials, 'No credentials in the session.');
        $this->assertSame(['id', 'secret', 'admin', 'regenerated'], array_keys($credentials));

        return $credentials;
    }

    /**
     * The client whose credentials the last request left in the session, as stored.
     *
     * @return \CakeDC\OAuth\Server\Client\Client
     */
    private function createdClient(): Client
    {
        $id = $this->storedCredentials()['id'];
        $this->assertIsString($id);
        $client = (new OrmStorage())->findClientById($id);
        $this->assertInstanceOf(Client::class, $client);

        return $client;
    }

    /**
     * Opens the credentials page with the session the last request left.
     *
     * @return string The page.
     */
    private function openCredentials(): string
    {
        $this->keepSession();
        $this->get('/oauth/admin/clients/credentials');
        $this->assertResponseOk();
        $this->assertAdminHeaders('the credentials page');

        return (string)$this->_response->getBody();
    }

    private function body(): string
    {
        return (string)$this->_response->getBody();
    }

    private static function xpath(string $html): DOMXPath
    {
        $document = new DOMDocument();
        libxml_use_internal_errors(true);
        $document->loadHTML('<?xml encoding="utf-8">' . $html);
        libxml_clear_errors();

        return new DOMXPath($document);
    }

    /**
     * The elements $query finds in $html.
     *
     * @param string $html The page.
     * @param string $query An XPath expression.
     * @return list<\DOMElement>
     */
    private static function elements(string $html, string $query): array
    {
        $found = [];
        foreach (self::xpath($html)->query($query) ?: [] as $node) {
            if ($node instanceof DOMElement) {
                $found[] = $node;
            }
        }

        return $found;
    }

    /**
     * The values of the redirect URI inputs, in order.
     *
     * @param string $html The page.
     * @return list<string>
     */
    private static function uriValues(string $html): array
    {
        return array_map(
            fn(DOMElement $input): string => $input->getAttribute('value'),
            self::elements($html, '//form//input[@name="redirect_uris[]"]'),
        );
    }

    /**
     * The value attributes of the inputs $query finds.
     *
     * @param string $html The page.
     * @param string $query An XPath expression.
     * @return list<string>
     */
    private static function valuesOf(string $html, string $query): array
    {
        return array_map(fn(DOMElement $input): string => $input->getAttribute('value'), self::elements($html, $query));
    }

    private function inputValue(string $html, string $id): string
    {
        $inputs = self::elements($html, '//input[@id="' . $id . '"]');
        $this->assertCount(1, $inputs, 'No input #' . $id);

        return $inputs[0]->getAttribute('value');
    }

    private function assertChecked(string $html, string $query, bool $checked = true): void
    {
        $inputs = self::elements($html, $query);
        $this->assertCount(1, $inputs, $query);
        $this->assertSame($checked, $inputs[0]->hasAttribute('checked'), $query);
    }

    /**
     * The error message shown next to the element with the id $id, or null when it has none.
     *
     * The element points to its message with aria-describedby, and the message sits beside it, or inside it for a
     * fieldset.
     *
     * @param string $html The page.
     * @param string $id The id of an input or a fieldset.
     * @return string|null
     */
    private function errorNextTo(string $html, string $id): ?string
    {
        $xpath = self::xpath($html);
        $element = ($xpath->query('//*[@id="' . $id . '"]') ?: null)?->item(0);
        $this->assertInstanceOf(DOMElement::class, $element, 'No element #' . $id);
        $describedBy = $element->getAttribute('aria-describedby');
        if ($describedBy === '') {
            return null;
        }
        $error = ($xpath->query('//*[@id="' . $describedBy . '"]') ?: null)?->item(0);
        $this->assertInstanceOf(DOMElement::class, $error, 'No message #' . $describedBy);
        $this->assertTrue(
            $error->parentNode === $element || $error->parentNode === $element->parentNode,
            'The message of #' . $id . ' is next to it.',
        );

        return trim((string)preg_replace('/\s+/u', ' ', $error->textContent));
    }

    public function testTheNewClientFormOffersEveryKindAndField(): void
    {
        $this->enableAdminForAdministrators();
        $this->signIn();

        $this->get('/oauth/admin/clients/new');

        $this->assertResponseOk();
        $this->assertAdminHeaders('the new client form');
        $html = $this->body();
        $this->assertResponseContains('<title>New OAuth client</title>');
        $forms = self::elements($html, '//form[@method="post"]');
        $this->assertCount(1, $forms);
        $this->assertSame('/oauth/admin/clients/new', $forms[0]->getAttribute('action'));
        $this->assertCount(1, self::elements($html, '//form//input[@type="hidden" and @name="_csrfToken"]'));
        $this->assertSame('', $this->inputValue($html, 'oauth-name'));
        $this->assertSame(['web', 'browser', 'native', 'service'], self::valuesOf($html, '//input[@name="kind"]'));
        $this->assertChecked($html, '//input[@name="kind" and @value="web"]');
        // One URI row and a spare one.
        $this->assertSame(['', ''], self::uriValues($html));
        $this->assertCount(1, self::elements($html, '//form//button[@name="more"]'));
        $this->assertChecked($html, '//input[@name="scopes_mode" and @value="any"]');
        $this->assertSame(
            ['content:read', 'content:write', 'content:publish', 'api'],
            self::valuesOf($html, '//input[@name="scopes[]"]'),
        );
        $this->assertStringContainsString('Read your posts', $html);
        $this->assertChecked($html, '//input[@id="oauth-introspection"]', false);
        // A service needs a service identity.
        $this->assertStringContainsString('OAuthServer.userProvider.forClient', $html);
        $this->assertStringContainsString('docs/users.md', $html);
        $this->assertCount(0, self::elements($html, '//*[contains(@class, "oauth-field-error")]'));
        $this->assertStringNotContainsString('<script', $html);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function kinds(): array
    {
        $signIn = [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN];

        return [
            'a web application with a server' => [
                [
                    'kind' => 'web',
                    'redirect_uris' => ['https://app.example/cb', ''],
                    'scopes_mode' => 'some',
                    'scopes' => ['content:read', 'api'],
                    'introspection' => '1',
                ],
                [
                    'authMethod' => ClientAuthMethod::SecretBasic,
                    'grantTypes' => $signIn,
                    'applicationType' => ApplicationType::Web,
                    'redirectUris' => ['https://app.example/cb'],
                    'scopes' => ['content:read', 'api'],
                    'allowIntrospection' => true,
                ],
            ],
            'a browser application' => [
                [
                    'kind' => 'browser',
                    'redirect_uris' => ['', 'https://spa.example/cb'],
                    'scopes_mode' => 'any',
                    'scopes' => ['api'],
                    // Not for a public client: ignored.
                    'introspection' => '1',
                ],
                [
                    'authMethod' => ClientAuthMethod::None,
                    'grantTypes' => $signIn,
                    'applicationType' => ApplicationType::Web,
                    'redirectUris' => ['https://spa.example/cb'],
                    'scopes' => null,
                    'allowIntrospection' => false,
                ],
            ],
            'a mobile or desktop application' => [
                [
                    'kind' => 'native',
                    'redirect_uris' => ['http://127.0.0.1:8123/callback', ' com.example.app:/oauth ', ''],
                ],
                [
                    'authMethod' => ClientAuthMethod::None,
                    'grantTypes' => $signIn,
                    'applicationType' => ApplicationType::Native,
                    'redirectUris' => ['http://127.0.0.1:8123/callback', 'com.example.app:/oauth'],
                    'scopes' => null,
                    'allowIntrospection' => false,
                ],
            ],
            'a service without a user' => [
                [
                    'kind' => 'service',
                    // A service has no redirect URIs: ignored.
                    'redirect_uris' => ['https://ignored.example/cb'],
                    'introspection' => '1',
                ],
                [
                    'authMethod' => ClientAuthMethod::SecretBasic,
                    'grantTypes' => [GrantType::CLIENT_CREDENTIALS],
                    'applicationType' => ApplicationType::Web,
                    'redirectUris' => [],
                    'scopes' => null,
                    'allowIntrospection' => true,
                ],
            ],
        ];
    }

    /**
     * @param array<string, mixed> $form What is posted besides the name.
     * @param array<string, mixed> $expected The stored client.
     * @return void
     */
    #[DataProvider('kinds')]
    public function testCreatesEachKindOfClient(array $form, array $expected): void
    {
        $before = $this->clientCount();

        $this->postNewClient(['name' => 'Reports'] + $form);

        $this->assertResponseCode(303);
        $this->assertSame($before + 1, $this->clientCount());
        $client = $this->createdClient();
        $this->assertSame('Reports', $client->name);
        $this->assertSame(ClientType::Registered, $client->type);
        $this->assertSame($expected, [
            'authMethod' => $client->authMethod,
            'grantTypes' => $client->grantTypes,
            'applicationType' => $client->applicationType,
            'redirectUris' => $client->redirectUris,
            'scopes' => $client->scopes,
            'allowIntrospection' => $client->allowIntrospection,
        ]);
        $secret = $this->storedCredentials()['secret'];
        if ($client->authMethod === ClientAuthMethod::None) {
            $this->assertNull($secret);
        } else {
            $this->assertIsString($secret);
            $this->assertNotSame('', $secret);
        }
    }

    public function testFieldErrorsShowNextToTheirField(): void
    {
        $before = $this->clientCount();

        // A bad second URI: the core's message next to that input, and everything typed is kept.
        $this->postNewClient([
            'name' => 'Reports',
            'kind' => 'web',
            'redirect_uris' => ['https://good.example/cb', 'http://bad.example/cb', ''],
            'scopes_mode' => 'some',
            'scopes' => ['api'],
            'introspection' => '1',
        ]);

        $this->assertResponseOk();
        $this->assertAdminHeaders('a field error');
        $html = $this->body();
        $this->assertSame(['https://good.example/cb', 'http://bad.example/cb', ''], self::uriValues($html));
        $this->assertNull($this->errorNextTo($html, 'oauth-redirect-uri-0'));
        $this->assertSame(
            'The redirect URI "http://bad.example/cb" http is only allowed for loopback addresses '
            . '(127.0.0.1, [::1], localhost).',
            $this->errorNextTo($html, 'oauth-redirect-uri-1'),
        );
        $this->assertNull($this->errorNextTo($html, 'oauth-name'));
        $this->assertNull($this->errorNextTo($html, 'oauth-redirect-uris'));
        $this->assertSame('Reports', $this->inputValue($html, 'oauth-name'));
        $this->assertChecked($html, '//input[@name="kind" and @value="web"]');
        $this->assertChecked($html, '//input[@name="scopes_mode" and @value="some"]');
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="api"]');
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="content:read"]', false);
        $this->assertChecked($html, '//input[@id="oauth-introspection"]');

        // A name too long: the core's message next to the name.
        $this->postNewClient([
            'name' => str_repeat('n', 256),
            'kind' => 'web',
            'redirect_uris' => ['https://good.example/cb'],
        ]);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertSame(
            'The name must have 1 to 255 visible characters, without control or invisible characters.',
            $this->errorNextTo($html, 'oauth-name'),
        );
        $this->assertSame(str_repeat('n', 256), $this->inputValue($html, 'oauth-name'));
        $this->assertSame(['https://good.example/cb', ''], self::uriValues($html));
        $this->assertNull($this->errorNextTo($html, 'oauth-redirect-uri-0'));

        $this->assertSame($before, $this->clientCount());
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));
    }

    /**
     * @return array<string, array{array<string, mixed>, string, string}>
     */
    public static function wrongForms(): array
    {
        $uris = ['redirect_uris' => ['https://app.example/cb']];
        $kind = 'Choose the kind of application.';
        $list = 'Enter each redirect URI in a field of its own.';

        return [
            'an unknown kind' => [['kind' => 'spaceship'] + $uris, 'oauth-kind', $kind],
            'no kind' => [$uris, 'oauth-kind', $kind],
            'a kind that is a list' => [['kind' => ['web']] + $uris, 'oauth-kind', $kind],
            'redirect URIs as a string' => [
                ['kind' => 'web', 'redirect_uris' => 'https://app.example/cb'],
                'oauth-redirect-uris',
                $list,
            ],
            'nested redirect URIs' => [
                ['kind' => 'web', 'redirect_uris' => [['https://app.example/cb']]],
                'oauth-redirect-uris',
                $list,
            ],
            'no redirect URI for a web application' => [
                ['kind' => 'web', 'redirect_uris' => ['', ' ']],
                'oauth-redirect-uris',
                'The authorization code grant needs at least one redirect URI.',
            ],
            'scopes as a string' => [
                ['kind' => 'web', 'scopes_mode' => 'some', 'scopes' => 'api'] + $uris,
                'oauth-scopes',
                'Choose the scopes from the list.',
            ],
            'only some scopes, and none chosen' => [
                ['kind' => 'web', 'scopes_mode' => 'some'] + $uris,
                'oauth-scopes',
                'Choose at least one scope, or allow any scope.',
            ],
            'a scope that does not exist' => [
                ['kind' => 'web', 'scopes_mode' => 'some', 'scopes' => ['api', 'nope']] + $uris,
                'oauth-scopes',
                'The scope "nope" does not exist.',
            ],
            'a name that is a list' => [
                ['name' => ['Reports'], 'kind' => 'web'] + $uris,
                'oauth-name',
                'The name must have 1 to 255 visible characters, without control or invisible characters.',
            ],
        ];
    }

    /**
     * @param array<string, mixed> $form What is posted (a name is added when there is none).
     * @param string $id The input or fieldset the error belongs to.
     * @param string $message The error.
     * @return void
     */
    #[DataProvider('wrongForms')]
    public function testEveryWrongFieldIsAnErrorNextToItNeverA500(array $form, string $id, string $message): void
    {
        $before = $this->clientCount();

        $this->postNewClient($form + ['name' => 'Reports']);

        $this->assertResponseOk();
        $this->assertAdminHeaders($id);
        $this->assertSame($message, $this->errorNextTo($this->body(), $id));
        $this->assertSame($before, $this->clientCount());
    }

    public function testAddAnotherUriAddsARowWithoutSaving(): void
    {
        $before = $this->clientCount();

        $this->postNewClient([
            'name' => 'Draft',
            'kind' => 'native',
            'redirect_uris' => ['http://127.0.0.1/cb', ''],
            'more' => '1',
        ]);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertSame(['http://127.0.0.1/cb', '', ''], self::uriValues($html));
        $this->assertSame('Draft', $this->inputValue($html, 'oauth-name'));
        $this->assertChecked($html, '//input[@name="kind" and @value="native"]');
        $this->assertCount(0, self::elements($html, '//*[contains(@class, "oauth-field-error")]'));
        $this->assertCount(1, self::elements($html, '//form//button[@name="more"]'));

        // Pressed again before typing: one more row each time.
        $this->postNewClient([
            'name' => 'Draft',
            'kind' => 'native',
            'redirect_uris' => ['http://127.0.0.1/cb', '', ''],
            'more' => '1',
        ]);
        $this->assertSame(['http://127.0.0.1/cb', '', '', ''], self::uriValues($this->body()));

        // Ten rows at most, and then the button is gone. An invalid URI is not checked yet.
        $this->postNewClient([
            'name' => '',
            'kind' => 'native',
            'redirect_uris' => array_merge(['not a uri'], array_fill(0, 9, '')),
            'more' => '1',
        ]);
        $html = $this->body();
        $this->assertSame(array_merge(['not a uri'], array_fill(0, 9, '')), self::uriValues($html));
        $this->assertCount(0, self::elements($html, '//form//button[@name="more"]'));
        $this->assertCount(0, self::elements($html, '//*[contains(@class, "oauth-field-error")]'));

        $this->assertSame($before, $this->clientCount());
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));
    }

    public function testElevenUrisAreRefused(): void
    {
        $before = $this->clientCount();
        $uris = array_map(fn(int $n): string => 'https://app' . $n . '.example/cb', range(1, 11));

        $this->postNewClient(['name' => 'Many', 'kind' => 'web', 'redirect_uris' => $uris]);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertSame('Register at most 10 redirect URIs.', $this->errorNextTo($html, 'oauth-redirect-uris'));
        $this->assertSame(array_slice($uris, 0, 10), self::uriValues($html));
        $this->assertCount(0, self::elements($html, '//form//button[@name="more"]'));
        $this->assertSame($before, $this->clientCount());

        // Ten are fine.
        $this->postNewClient(['name' => 'Many', 'kind' => 'web', 'redirect_uris' => array_slice($uris, 0, 10)]);
        $this->assertResponseCode(303);
        $this->assertSame(array_slice($uris, 0, 10), $this->createdClient()->redirectUris);
    }

    public function testAUnicodeNameIsKept(): void
    {
        $name = 'Café Ünïcödé 日本語 🚀';

        $this->postNewClient(['name' => $name, 'kind' => 'browser', 'redirect_uris' => ['https://spa.example/cb']]);

        $this->assertResponseCode(303);
        $this->assertSame($name, $this->createdClient()->name);
        $this->assertStringContainsString($name, $this->openCredentials());

        // Typed back unchanged after an error.
        $this->postNewClient(['name' => $name, 'kind' => 'browser', 'redirect_uris' => ['http://spa.example/cb']]);
        $this->assertResponseOk();
        $this->assertSame($name, $this->inputValue($this->body(), 'oauth-name'));
    }

    public function testTheSecretIsShownOnceAfterARedirect(): void
    {
        $this->postNewClient(['name' => 'Reports', 'kind' => 'web', 'redirect_uris' => ['https://app.example/cb']]);

        $this->assertResponseCode(303);
        $this->assertRedirect(['_name' => 'oauth.admin.clients.credentials']);
        $this->assertAdminHeaders('303 after creating');
        $secret = $this->storedCredentials()['secret'];
        $this->assertIsString($secret);
        $client = $this->createdClient();
        $this->assertStringNotContainsString($secret, $this->body());

        $html = $this->openCredentials();
        $this->assertStringContainsString($client->clientId, $html);
        $this->assertStringContainsString($secret, $html);
        $this->assertStringContainsString('Copy the secret now: it will not be shown again.', $html);
        $urls = [
            'http://localhost',
            'http://localhost/oauth/authorize',
            'http://localhost/oauth/token',
            'http://localhost/.well-known/oauth-authorization-server',
        ];
        foreach ($urls as $url) {
            $this->assertStringContainsString('>' . $url . '<', $html);
        }
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY), 'The page read the key once.');

        // Reloaded, or opened in a second tab: no secret, and a way back to the list.
        $html = $this->openCredentials();
        $this->assertStringNotContainsString($secret, $html);
        $this->assertStringNotContainsString($client->clientId, $html);
        $this->assertStringContainsString('These credentials were already shown', $html);
        $this->assertStringContainsString('href="/oauth/admin/clients"', $html);
    }

    public function testAHeadRequestDoesNotUseUpTheSecret(): void
    {
        $this->postNewClient(['name' => 'Reports', 'kind' => 'web', 'redirect_uris' => ['https://app.example/cb']]);
        $secret = $this->storedCredentials()['secret'];
        $this->assertIsString($secret);

        // A HEAD shows nothing to anybody, so it must not take the only view of the secret.
        $this->keepSession();
        $this->head('/oauth/admin/clients/credentials');
        $this->assertResponseOk();
        $this->assertSame($secret, $this->storedCredentials()['secret']);

        $this->assertStringContainsString($secret, $this->openCredentials());
    }

    public function testTheSecretIsNeverLoggedOrFlashed(): void
    {
        // Every log message, whatever its scope.
        Log::setConfig('all_capture', ['className' => ArrayLog::class, 'scopes' => []]);
        try {
            $this->postNewClient(['name' => 'Nightly sync', 'kind' => 'service']);
            $this->assertResponseCode(303);
            $secret = $this->storedCredentials()['secret'];
            $this->assertIsString($secret);
            // Only the credentials key holds it.
            $session = self::sessionData();
            unset($session['OAuthServer']['admin']['credentials']);
            $this->assertStringNotContainsString($secret, serialize($session));

            $this->assertStringContainsString($secret, $this->openCredentials());
            $this->openCredentials();

            $all = Log::engine('all_capture');
            $this->assertInstanceOf(ArrayLog::class, $all);
            $this->assertNotSame([], $all->read(), 'The creation was logged.');
            $this->assertStringNotContainsString($secret, implode("\n", $all->read()));
            $this->assertStringNotContainsString($secret, $this->logged());
            $this->assertArrayNotHasKey('Flash', self::sessionData());
            $this->assertStringNotContainsString($secret, serialize(self::sessionData()));
        } finally {
            Log::drop('all_capture');
        }
    }

    public function testAPublicClientHasNoSecretOnTheCredentialsPage(): void
    {
        $this->postNewClient(['name' => 'Spa', 'kind' => 'browser', 'redirect_uris' => ['https://spa.example/cb']]);

        $this->assertResponseCode(303);
        $this->assertNull($this->storedCredentials()['secret']);
        $client = $this->createdClient();
        $html = $this->openCredentials();
        $this->assertStringContainsString($client->clientId, $html);
        $this->assertStringNotContainsString('Client secret', $html);
        $this->assertStringNotContainsString('will not be shown again', $html);
        $this->assertStringContainsString('A public client has no secret', $html);
        $this->assertStringContainsString('>http://localhost/oauth/token<', $html);
    }

    public function testTheCredentialsPageSaysWhetherTheClientIsNewOrHasANewSecret(): void
    {
        $sentence = fn(string $html): string => trim((string)preg_replace(
            '/\s+/u',
            ' ',
            self::elements($html, '//p[q]')[0]->textContent,
        ));

        $this->postNewClient(['name' => 'Reports', 'kind' => 'web', 'redirect_uris' => ['https://app.example/cb']]);
        $this->assertResponseCode(303);
        $this->assertFalse($this->storedCredentials()['regenerated']);
        $client = $this->createdClient();
        $html = $this->openCredentials();
        $this->assertFalse($this->viewVariable('regenerated'));
        $this->assertSame(
            'The client Reports is ready. Give these details to whoever sets up the application.',
            $sentence($html),
        );

        $this->post($this->viewPath($client, '/secret'));
        $this->assertResponseCode(303);
        $this->assertTrue($this->storedCredentials()['regenerated']);
        $html = $this->openCredentials();
        $this->assertTrue($this->viewVariable('regenerated'));
        $this->assertSame(
            'The client Reports has a new secret. Give it to whoever sets up the application.',
            $sentence($html),
        );
        $this->assertStringNotContainsString('is ready', $html);
        $this->assertSame(['Reports'], self::quotedNames($html, 'p'));
    }

    public function testCreatingLogsAndEvents(): void
    {
        $events = [];
        EventManager::instance()->on(
            'OAuthServer.clientRegistered',
            function (EventInterface $event) use (&$events): void {
                $events[] = $event;
            },
        );

        $this->postNewClient(['name' => 'Reports', 'kind' => 'web', 'redirect_uris' => ['https://app.example/cb']]);

        $this->assertResponseCode(303);
        $client = $this->createdClient();
        $secret = $this->storedCredentials()['secret'];
        $this->assertIsString($secret);
        $this->assertCount(1, $events);
        $registered = $events[0]->getData('event');
        $this->assertInstanceOf(ClientRegistered::class, $registered);
        $this->assertSame($client->id, $registered->client->id);
        $this->assertStringNotContainsString($secret, print_r($events[0]->getData(), true));
        // Ada's subject is her id.
        $this->assertStringContainsString(
            'The administrator 1 created the OAuth client ' . $client->clientId,
            $this->logged(),
        );
        $this->assertStringNotContainsString($secret, $this->logged());
    }

    public function testTheFormCanLeaveOutTheKindAndShowsOtherErrorsAtTheTop(): void
    {
        $this->enableAdminForAdministrators();
        Router::reload();
        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));
        $editUrl = '/oauth/admin/clients/' . self::CLIENT_ID . '/edit';
        $render = function (string $kind, array $errors) use ($editUrl): string {
            $view = new View(new ServerRequest(['url' => $editUrl]));
            $view->setPlugin('CakeDC/OAuthServer');
            $view->setTemplatePath('OAuthClients');
            $view->set([
                'formTitle' => 'Edit Reports',
                'formAction' => ['_name' => 'oauth.admin.clients.edit', 'id' => self::CLIENT_ID],
                'submitLabel' => 'Save changes',
                'chooseKind' => false,
                'values' => [
                    'name' => 'Reports',
                    'kind' => $kind,
                    'redirect_uris' => ['https://app.example/cb'],
                    'scopes_mode' => 'any',
                    'scopes' => [],
                    'introspection' => false,
                ],
                'errors' => $errors,
                'uriRows' => 2,
                'canAddUri' => true,
                'scopeChoices' => ['api' => 'Use the API'],
            ]);

            return $view->render('form', false);
        };

        // The kind as text, not a choice; a public kind offers no introspection.
        $html = $render('browser', ['form' => 'Something without a field went wrong.']);
        $this->assertCount(0, self::elements($html, '//input[@name="kind"]'));
        $this->assertStringContainsString('Browser application', $html);
        $this->assertCount(0, self::elements($html, '//input[@name="introspection"]'));
        $this->assertSame(['https://app.example/cb', ''], self::uriValues($html));
        $this->assertSame($editUrl, self::elements($html, '//form')[0]->getAttribute('action'));
        $this->assertSame(['Save changes'], array_map(
            fn(DOMElement $button): string => trim($button->textContent),
            self::elements($html, '//form//button[not(@name)]'),
        ));
        // An error without a field of its own leads the form.
        $top = self::elements($html, '//form//*[@id="oauth-form-error"]');
        $this->assertCount(1, $top);
        $this->assertSame('Something without a field went wrong.', trim($top[0]->textContent));
        $this->assertCount(1, self::elements($html, '//*[@id="oauth-form-error"]/following::input[@id="oauth-name"]'));

        // A service: no redirect URIs, introspection offered.
        $html = $render('service', []);
        $this->assertSame([], self::uriValues($html));
        $this->assertCount(0, self::elements($html, '//form//button[@name="more"]'));
        $this->assertCount(1, self::elements($html, '//input[@name="introspection"]'));
        $this->assertStringContainsString('Service without a user', $html);
        $this->assertCount(0, self::elements($html, '//*[@id="oauth-form-error"]'));

        // Where the core's refusals go: grant types have no input on the form, so the top.
        $errors = new ReflectionMethod(OAuthClientsController::class, 'clientErrors');
        $refusal = fn(string $field, ?string $uri = null): InvalidClientException => new InvalidClientException(
            'Refused.',
            $field,
            $uri,
        );
        $uris = ['https://a.example/cb', 'https://b.example/cb'];
        $this->assertSame(
            ['form' => 'Refused.'],
            $errors->invoke(null, $refusal(InvalidClientException::FIELD_GRANT_TYPES), $uris),
        );
        $this->assertSame(
            ['redirect_uris.1' => 'Refused.'],
            $errors->invoke(null, $refusal(InvalidClientException::FIELD_REDIRECT_URIS, $uris[1]), $uris),
        );
        $this->assertSame(
            ['redirect_uris' => 'Refused.'],
            $errors->invoke(null, $refusal(InvalidClientException::FIELD_REDIRECT_URIS), $uris),
        );
        $this->assertSame(
            ['introspection' => 'Refused.'],
            $errors->invoke(null, $refusal(InvalidClientException::FIELD_INTROSPECTION), $uris),
        );
    }

    /**
     * Stores a client with the settings the client page and the edit form care about.
     *
     * @param string $name Its name.
     * @param \CakeDC\OAuth\Server\Client\ClientType $type How it came to exist.
     * @param bool $confidential Whether it has a secret.
     * @param list<string> $grantTypes Its grant types.
     * @param \CakeDC\OAuth\Server\Client\ApplicationType $applicationType Its application type.
     * @param list<string>|null $scopes Its scopes; null for any.
     * @param array<string, mixed> $more More constructor arguments (`revokedAt`, `lastUsedAt`, `clientId`...).
     * @return \CakeDC\OAuth\Server\Client\Client
     */
    private function storeClient(
        string $name,
        ClientType $type = ClientType::Registered,
        bool $confidential = true,
        array $grantTypes = [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
        ApplicationType $applicationType = ApplicationType::Web,
        ?array $scopes = null,
        array $more = [],
    ): Client {
        static $n = 0;
        $n++;
        $client = new Client(...$more + [
            'id' => sprintf('00000000-0000-4000-9000-%012d', $n),
            'clientId' => sprintf('33333333-3333-4333-8333-%012d', $n),
            'type' => $type,
            'applicationType' => $applicationType,
            'name' => $name,
            'redirectUris' => $grantTypes === [GrantType::CLIENT_CREDENTIALS] ? [] : ['https://app.example/cb'],
            'grantTypes' => $grantTypes,
            'authMethod' => $confidential ? ClientAuthMethod::SecretBasic : ClientAuthMethod::None,
            'createdAt' => new DateTimeImmutable('2026-01-02 03:04:05 UTC'),
            'secretHash' => $confidential ? hash('sha256', 'a-secret') : null,
            'scopes' => $scopes,
        ]);
        (new OrmStorage())->saveClient($client);

        return $client;
    }

    /**
     * Stores a token of a client.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client Its client.
     * @param string $subject Who it belongs to.
     * @param string $subjectType `user` or `client`.
     * @param string|null $expires When it expires (UTC), if ever.
     * @param string|null $revoked When it was revoked (UTC), if so.
     * @return void
     */
    private function storeToken(
        Client $client,
        string $subject,
        string $subjectType = 'user',
        ?string $expires = '2999-01-01 00:00:00',
        ?string $revoked = null,
    ): void {
        static $n = 0;
        $n++;
        $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->getConnection()->insert(TableNames::of('tokens'), [
            'id' => sprintf('00000000-0000-4000-a000-%012d', $n),
            'token_hash' => hash('sha256', 'token-' . $n),
            'type' => 'access',
            'family_id' => sprintf('00000000-0000-4000-b000-%012d', $n),
            'oauth_client_id' => $client->id,
            'subject' => $subject,
            'subject_type' => $subjectType,
            'resource' => 'https://example.com/mcp',
            'scopes' => '[]',
            'expires_at' => $expires,
            'revoked_at' => $revoked,
            'created' => '2026-01-01 00:00:00',
            'modified' => '2026-01-01 00:00:00',
        ]);
    }

    private function viewPath(Client $client, string $suffix = ''): string
    {
        return '/oauth/admin/clients/' . $client->id . $suffix;
    }

    private function openAsAdmin(string $path): string
    {
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->get($path);
        $this->assertResponseOk();
        $this->assertAdminHeaders($path);

        return $this->body();
    }

    /**
     * The actions the buttons of the client page lead to, in order (`edit`, `secret`, `revoke`, `sessions`).
     *
     * @param string $html The page.
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return list<string>
     */
    private function buttonsOf(string $html, Client $client): array
    {
        $actions = [];
        foreach (self::elements($html, '//a[contains(@class, "oauth-button")]') as $link) {
            $href = $link->getAttribute('href');
            $this->assertStringStartsWith('/oauth/admin/clients/' . $client->id . '/', $href);
            $actions[] = substr($href, strlen('/oauth/admin/clients/' . $client->id . '/'));
        }

        return $actions;
    }

    public function testTheClientPageShowsEverything(): void
    {
        $client = $this->storeClient(
            'Reports <b>&',
            scopes: ['api', 'content:read'],
            more: [
                'redirectUris' => ['https://app.example/cb', 'https://app.example/other'],
                'allowIntrospection' => true,
                'lastUsedAt' => new DateTimeImmutable('2026-02-03 04:05:06 UTC'),
            ],
        );
        // Two people, one with two tokens; a revoked one, an expired one, a service's: none of them counts.
        $this->storeToken($client, '1');
        $this->storeToken($client, '1', expires: null);
        $this->storeToken($client, '2');
        $this->storeToken($client, '3', revoked: '2026-01-05 00:00:00');
        $this->storeToken($client, '4', expires: '2000-01-01 00:00:00');
        $this->storeToken($client, 'svc', 'client');
        $other = $this->storeClient('Other');
        $this->storeToken($other, '9');

        $html = $this->openAsAdmin($this->viewPath($client));

        $this->assertSame(2, $this->viewVariable('connectedPeople'));
        $this->assertSame($client->id, $this->viewVariable('client')->id);
        $this->assertStringContainsString('<title>Reports &lt;b&gt;&amp;</title>', $html);
        $this->assertStringContainsString('<h1>Reports &lt;b&gt;&amp;</h1>', $html);
        $this->assertStringNotContainsString('<b>', $html);
        $this->assertSame($client->clientId, $this->inputValue($html, 'oauth-client-id'));
        $text = trim((string)preg_replace('/\s+/', ' ', strip_tags($html)));
        foreach (
            [
                'Manual', 'Confidential', 'Web', 'authorization_code', 'refresh_token',
                'https://app.example/cb', 'https://app.example/other', 'api', 'content:read',
                '2026-01-02 03:04 UTC', '2026-02-03 04:05 UTC', 'Active',
            ] as $expected
        ) {
            $this->assertStringContainsString($expected, $text);
        }
        $this->assertStringNotContainsString('Any scope', $text);
        $this->assertSame('2', trim(self::elements($html, '//*[@id="oauth-connected-people"]')[0]->textContent));
        $this->assertCount(0, self::elements($html, '//*[@id="oauth-revoked-at"]'));
        $this->assertStringNotContainsString('<script', $html);
        $this->assertStringNotContainsString('a-secret', $html);
        $this->assertStringNotContainsString(hash('sha256', 'a-secret'), $html);

        // Any scope, never used, revoked.
        $revoked = $this->storeClient('Gone', more: [
            'revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC'),
        ]);
        $html = $this->openAsAdmin($this->viewPath($revoked));
        $this->assertSame(0, $this->viewVariable('connectedPeople'));
        $text = trim((string)preg_replace('/\s+/', ' ', strip_tags($html)));
        $this->assertStringContainsString('Any scope', $text);
        $this->assertStringContainsString('Never', $text);
        $this->assertStringContainsString('Revoked', $text);
        $this->assertStringContainsString(
            '2026-03-04 05:06 UTC',
            self::elements($html, '//*[@id="oauth-revoked-at"]')[0]->textContent,
        );
    }

    /**
     * The text of the one element with $id on the page.
     *
     * @param string $html The page.
     * @param string $id The id.
     * @return string
     */
    private function textOf(string $html, string $id): string
    {
        $found = self::elements($html, '//*[@id="' . $id . '"]');
        $this->assertCount(1, $found, 'No element #' . $id);

        return trim($found[0]->textContent);
    }

    public function testTheClientPageShowsWhatAClientDeclaredAsText(): void
    {
        $optional = [
            'oauth-client-uri',
            'oauth-logo-uri',
            'oauth-metadata-fetched-at',
            'oauth-metadata-expires-at',
            'oauth-metadata',
        ];
        // A self-registered client chose all of this, markup included.
        $metadata = [
            'client_name' => 'Self <b>made</b>',
            'redirect_uris' => ['https://app.example/cb'],
            'software_id' => '<script>alert(1)</script>',
        ];
        $dynamic = $this->storeClient('Self made', ClientType::Dynamic, false, more: [
            'clientUri' => 'https://app.example/?q=<b>&x="y"',
            'logoUri' => 'https://cdn.example/logo.png?<img src=x>',
            'metadata' => $metadata,
        ]);

        $html = $this->openAsAdmin($this->viewPath($dynamic));

        $this->assertSame('https://app.example/?q=<b>&x="y"', $this->textOf($html, 'oauth-client-uri'));
        $this->assertSame('https://cdn.example/logo.png?<img src=x>', $this->textOf($html, 'oauth-logo-uri'));
        $this->assertSame($metadata, json_decode($this->textOf($html, 'oauth-metadata'), true));
        // Text only: no image fetched from a host the client chose, no markup of its own, no link either.
        $this->assertCount(0, self::elements($html, '//img'));
        $this->assertStringNotContainsString('<img', $html);
        $this->assertStringNotContainsString('<script', $html);
        $this->assertStringNotContainsString('<b>', $html);
        $this->assertCount(
            0,
            self::elements($html, '//a[contains(@href, "app.example") or contains(@href, "cdn.example")]'),
        );
        // Never fetched: no rows for it.
        $this->assertCount(0, self::elements($html, '//*[@id="oauth-metadata-fetched-at"]'));
        $this->assertCount(0, self::elements($html, '//*[@id="oauth-metadata-expires-at"]'));

        // A metadata document client: when its document was fetched, when it is fetched again, and the document.
        $document = [
            'client_id' => 'https://claude.example/client.json',
            'client_name' => 'Claude',
            'redirect_uris' => ['https://claude.example/cb'],
        ];
        $fetched = $this->storeClient('Claude', ClientType::MetadataDocument, false, more: [
            'clientId' => 'https://claude.example/client.json',
            'clientUri' => 'https://claude.example/',
            'metadata' => $document,
            'metadataFetchedAt' => new DateTimeImmutable('2026-04-05 06:07:08 UTC'),
            'metadataExpiresAt' => new DateTimeImmutable('2026-04-06 06:07:08 UTC'),
        ]);

        $html = $this->openAsAdmin($this->viewPath($fetched));

        $this->assertSame('https://claude.example/', $this->textOf($html, 'oauth-client-uri'));
        $this->assertSame('2026-04-05 06:07 UTC', $this->textOf($html, 'oauth-metadata-fetched-at'));
        $this->assertSame('2026-04-06 06:07 UTC', $this->textOf($html, 'oauth-metadata-expires-at'));
        $this->assertSame($document, json_decode($this->textOf($html, 'oauth-metadata'), true));
        $this->assertCount(0, self::elements($html, '//*[@id="oauth-logo-uri"]'));

        // A manual client has none of them: no empty rows.
        $html = $this->openAsAdmin($this->viewPath($this->storeClient('Manual')));
        foreach ($optional as $id) {
            $this->assertCount(0, self::elements($html, '//*[@id="' . $id . '"]'), $id);
        }
    }

    public function testButtonsDependOnTheClient(): void
    {
        $this->enableAdminForAdministrators();
        $this->signIn();
        $cases = [
            'manual confidential' => [$this->storeClient('A'), ['edit', 'secret', 'revoke'], [true, true, true, false]],
            'manual public' => [
                $this->storeClient('B', confidential: false),
                ['edit', 'revoke'],
                [true, false, true, false],
            ],
            'dynamic' => [
                $this->storeClient('C', ClientType::Dynamic),
                ['revoke'],
                [false, false, true, false],
            ],
            'metadata document' => [
                $this->storeClient('D', ClientType::MetadataDocument, false, more: [
                    'clientId' => 'https://app.example/client.json',
                ]),
                ['sessions'],
                [false, false, false, true],
            ],
            'revoked' => [
                $this->storeClient('E', more: ['revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC')]),
                [],
                [false, false, false, false],
            ],
            'revoked metadata document' => [
                $this->storeClient('F', ClientType::MetadataDocument, false, more: [
                    'clientId' => 'https://app.example/other.json',
                    'revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC'),
                ]),
                [],
                [false, false, false, false],
            ],
        ];
        foreach ($cases as $label => [$client, $buttons, $flags]) {
            $this->get($this->viewPath($client));
            $this->assertResponseOk($label);
            $html = $this->body();
            $this->assertSame($buttons, $this->buttonsOf($html, $client), $label);
            $this->assertSame(
                $flags,
                [
                    $this->viewVariable('canEdit'),
                    $this->viewVariable('canRegenerate'),
                    $this->viewVariable('canRevoke'),
                    $this->viewVariable('canEndSessions'),
                ],
                $label,
            );
            $isMetadata = $client->type === ClientType::MetadataDocument;
            $this->assertSame(
                $isMetadata,
                str_contains($html, 'cimd.allowedHosts') && str_contains($html, 'cimd.enabled'),
                $label,
            );
            if ($isMetadata) {
                $this->assertStringContainsString('bin/cake oauth client revoke', $html, $label);
            }
        }
    }

    public function testNotAUuidOrUnknownIs404(): void
    {
        $this->enableAdminForAdministrators();
        Router::reload();
        (new OAuthServerPlugin())->routes(Router::createRouteBuilder('/'));
        // A client page without a UUID does not even route: the controller never sees the id.
        foreach (['/not-a-uuid', '/1', '/' . self::CLIENT_ID . 'x'] as $id) {
            foreach (['', '/edit'] as $suffix) {
                try {
                    Router::getRouteCollection()->parseRequest(new ServerRequest([
                        'url' => '/oauth/admin/clients' . $id . $suffix,
                        'environment' => ['REQUEST_METHOD' => 'GET'],
                    ]));
                    $this->fail('Routed: ' . $id . $suffix);
                } catch (MissingRouteException) {
                    // Expected.
                }
            }
        }

        // A UUID nobody has is a 404 on the page and the form, GET and POST, with the admin headers.
        $this->signIn();
        $this->enableCsrfToken();
        foreach (['/' . self::CLIENT_ID, '/' . strtoupper(self::CLIENT_ID)] as $id) {
            foreach (['', '/edit'] as $suffix) {
                $this->get('/oauth/admin/clients' . $id . $suffix);
                $this->assertResponseCode(404, $id . $suffix);
                $this->assertAdminHeaders($id . $suffix);
            }
            $this->post('/oauth/admin/clients' . $id . '/edit', ['name' => 'x']);
            $this->assertResponseCode(404);
        }
    }

    public function testTheEditFormIsPrefilled(): void
    {
        $client = $this->storeClient('Reports', scopes: ['api', 'content:read'], more: [
            'redirectUris' => ['https://app.example/cb', 'https://app.example/other'],
            'allowIntrospection' => true,
        ]);

        $html = $this->openAsAdmin($this->viewPath($client, '/edit'));

        $this->assertResponseContains('<title>Edit Reports</title>');
        $this->assertSame($this->viewPath($client, '/edit'), self::elements($html, '//form')[0]->getAttribute('action'));
        $this->assertSame('Reports', $this->inputValue($html, 'oauth-name'));
        $this->assertSame(['https://app.example/cb', 'https://app.example/other', ''], self::uriValues($html));
        $this->assertChecked($html, '//input[@name="scopes_mode" and @value="some"]');
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="api"]');
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="content:read"]');
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="content:write"]', false);
        $this->assertChecked($html, '//input[@id="oauth-introspection"]');
        $this->assertCount(0, self::elements($html, '//input[@name="kind"]'));
        $this->assertStringContainsString('Web application with a server', $html);
        $this->assertSame(['Save changes'], array_map(
            fn(DOMElement $button): string => trim($button->textContent),
            self::elements($html, '//form//button[not(@name)]'),
        ));

        // A client of any scope.
        $any = $this->storeClient('Anything');
        $html = $this->openAsAdmin($this->viewPath($any, '/edit'));
        $this->assertChecked($html, '//input[@name="scopes_mode" and @value="any"]');
        $this->assertChecked($html, '//input[@id="oauth-introspection"]', false);
    }

    /**
     * @return array<string, array{bool, list<string>, \CakeDC\OAuth\Server\Client\ApplicationType, string, bool, bool}>
     */
    public static function editableKinds(): array
    {
        $codeGrants = [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN];

        return [
            'web' => [true, $codeGrants, ApplicationType::Web, 'Web application with a server', true, true],
            'browser' => [false, $codeGrants, ApplicationType::Web, 'Browser application', true, false],
            'native' => [false, $codeGrants, ApplicationType::Native, 'Mobile or desktop application', true, false],
            'service' => [
                true,
                [GrantType::CLIENT_CREDENTIALS],
                ApplicationType::Web,
                'Service without a user',
                false,
                true,
            ],
        ];
    }

    /**
     * @param bool $confidential Whether the client has a secret.
     * @param list<string> $grants Its grant types.
     * @param \CakeDC\OAuth\Server\Client\ApplicationType $application Its application type.
     * @param string $label The kind the form shows.
     * @param bool $uris Whether the form has redirect URI inputs.
     * @param bool $introspection Whether the form offers introspection.
     * @return void
     */
    #[DataProvider('editableKinds')]
    public function testTheEditFormShowsTheKindAsText(
        bool $confidential,
        array $grants,
        ApplicationType $application,
        string $label,
        bool $uris,
        bool $introspection,
    ): void {
        $client = $this->storeClient('Kind', confidential: $confidential, grantTypes: $grants, applicationType: $application);

        $html = $this->openAsAdmin($this->viewPath($client, '/edit'));

        $this->assertStringContainsString($label, $html);
        $this->assertCount(0, self::elements($html, '//input[@name="kind"]'));
        $this->assertSame($uris, self::uriValues($html) !== []);
        $this->assertSame($introspection, self::elements($html, '//input[@name="introspection"]') !== []);
    }

    public function testEditChangesTheManualSettings(): void
    {
        $client = $this->storeClient('Old', scopes: null);
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        // Whatever else the form carries is ignored.
        $this->post($this->viewPath($client, '/edit'), [
            'name' => '  New name ',
            'redirect_uris' => ['https://new.example/cb', '', 'https://new.example/two'],
            'scopes_mode' => 'some',
            'scopes' => ['api', 'content:read'],
            'introspection' => '1',
            'kind' => 'service',
            'grant_types' => ['client_credentials'],
            'grantTypes' => ['client_credentials'],
            'application_type' => 'native',
            'confidential' => '0',
            'type' => 'dynamic',
            'client_id' => 'forged',
            'secret' => 'forged',
        ]);

        $this->assertResponseCode(303);
        // The controller redirects to the full URL, and CakePHP 5.1 compares the header exactly as given.
        $this->assertRedirectEquals('http://localhost/oauth/admin/clients/' . $client->id);
        $this->assertAdminHeaders('the redirect');
        $stored = (new OrmStorage())->findClientById($client->id);
        $this->assertInstanceOf(Client::class, $stored);
        $this->assertSame('New name', $stored->name);
        $this->assertSame(['https://new.example/cb', 'https://new.example/two'], $stored->redirectUris);
        $this->assertSame(['api', 'content:read'], $stored->scopes);
        $this->assertTrue($stored->allowIntrospection);
        $this->assertSame(ClientType::Registered, $stored->type);
        $this->assertSame($client->grantTypes, $stored->grantTypes);
        $this->assertSame(ApplicationType::Web, $stored->applicationType);
        $this->assertSame(ClientAuthMethod::SecretBasic, $stored->authMethod);
        $this->assertSame($client->secretHash, $stored->secretHash);
        $this->assertSame($client->clientId, $stored->clientId);
        $this->assertEquals($client->createdAt, $stored->createdAt);

        // Back to any scope and no introspection.
        $this->post($this->viewPath($client, '/edit'), [
            'name' => 'New name',
            'redirect_uris' => ['https://new.example/cb'],
            'scopes_mode' => 'any',
            'scopes' => ['api'],
        ]);

        $this->assertResponseCode(303);
        $stored = (new OrmStorage())->findClientById($client->id);
        $this->assertInstanceOf(Client::class, $stored);
        $this->assertNull($stored->scopes);
        $this->assertFalse($stored->allowIntrospection);
    }

    public function testEditShowsFieldErrors(): void
    {
        $client = $this->storeClient('Old', scopes: ['api']);
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        $this->post($this->viewPath($client, '/edit'), [
            'name' => '',
            'redirect_uris' => ['https://good.example/cb', 'http://bad.example/cb'],
            'scopes_mode' => 'some',
            'scopes' => ['api', 'content:read'],
            'introspection' => '1',
        ]);

        $this->assertResponseOk();
        $this->assertAdminHeaders('a field error');
        $html = $this->body();
        $this->assertSame(
            'The name must have 1 to 255 visible characters, without control or invisible characters.',
            $this->errorNextTo($html, 'oauth-name'),
        );
        $this->assertNull($this->errorNextTo($html, 'oauth-redirect-uri-1'));

        $this->post($this->viewPath($client, '/edit'), [
            'name' => 'Fine',
            'redirect_uris' => ['https://good.example/cb', 'http://bad.example/cb'],
            'scopes_mode' => 'some',
            'scopes' => ['api', 'content:read'],
            'introspection' => '1',
        ]);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertStringContainsString(
            'http is only allowed for loopback',
            (string)$this->errorNextTo($html, 'oauth-redirect-uri-1'),
        );
        $this->assertNull($this->errorNextTo($html, 'oauth-redirect-uri-0'));
        $this->assertNull($this->errorNextTo($html, 'oauth-name'));
        $this->assertSame('Fine', $this->inputValue($html, 'oauth-name'));
        // What was typed is kept.
        $this->assertSame(['https://good.example/cb', 'http://bad.example/cb', ''], self::uriValues($html));
        $this->assertChecked($html, '//input[@name="scopes[]" and @value="content:read"]');
        $this->assertChecked($html, '//input[@id="oauth-introspection"]');
        $this->assertCount(0, self::elements($html, '//input[@name="kind"]'));
        $stored = (new OrmStorage())->findClientById($client->id);
        $this->assertSame('Old', $stored?->name);
        $this->assertSame(['api'], $stored?->scopes);
        $this->assertSame(['https://app.example/cb'], $stored?->redirectUris);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function malformedUris(): array
    {
        return [
            'a string' => [['redirect_uris' => 'https://app.example/cb']],
            'nested arrays' => [['redirect_uris' => [['https://app.example/cb']]]],
        ];
    }

    /**
     * @param array<string, mixed> $form The wrong part of the form.
     * @return void
     */
    #[DataProvider('malformedUris')]
    public function testMalformedUriInputIsAFieldError(array $form): void
    {
        $client = $this->storeClient('Old');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        $this->post($this->viewPath($client, '/edit'), ['name' => 'Changed'] + $form);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertNotNull($this->errorNextTo($html, 'oauth-redirect-uris'));
        $this->assertSame('Changed', $this->inputValue($html, 'oauth-name'));
        $stored = (new OrmStorage())->findClientById($client->id);
        $this->assertSame('Old', $stored?->name);
        $this->assertSame(['https://app.example/cb'], $stored?->redirectUris);
    }

    public function testDynamicMetadataAndRevokedClientsCannotBeEdited(): void
    {
        $revokedAt = new DateTimeImmutable('2026-03-04 05:06:07 UTC');
        $clients = [
            'dynamic' => $this->storeClient('Dyn', ClientType::Dynamic, false),
            'metadata' => $this->storeClient('Meta', ClientType::MetadataDocument, false, more: [
                'clientId' => 'https://app.example/meta.json',
            ]),
            'revoked' => $this->storeClient('Revoked', more: ['revokedAt' => $revokedAt]),
        ];
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        foreach ($clients as $label => $client) {
            $this->get($this->viewPath($client, '/edit'));
            $this->assertResponseCode(404, $label);
            $this->assertAdminHeaders($label . ' GET');
            $this->post($this->viewPath($client, '/edit'), [
                'name' => 'Changed',
                'redirect_uris' => ['https://changed.example/cb'],
                'scopes_mode' => 'any',
            ]);
            $this->assertResponseCode(404, $label);
            $this->assertAdminHeaders($label . ' POST');
            $stored = (new OrmStorage())->findClientById($client->id);
            $this->assertEquals($client, $stored, $label);
        }
    }

    public function testEditKeepsTheRedirectUrisOfAClientWithoutTheAuthorizationCodeGrant(): void
    {
        // The core accepts redirect URIs on such a client (oauth client add can register them); they are no use to
        // it, the form has no input for them, and a save keeps them as they are.
        $stored = ['https://svc.example/cb'];
        $clients = [
            'client credentials' => $this->storeClient('Service', grantTypes: [GrantType::CLIENT_CREDENTIALS], more: [
                'redirectUris' => $stored,
            ]),
            'client credentials and refresh token' => $this->storeClient(
                'Service with refresh',
                grantTypes: [GrantType::CLIENT_CREDENTIALS, GrantType::REFRESH_TOKEN],
                more: ['redirectUris' => $stored],
            ),
        ];
        foreach ($clients as $label => $client) {
            $html = $this->openAsAdmin($this->viewPath($client, '/edit'));
            $this->assertSame([], self::uriValues($html), $label);
            $this->assertStringContainsString('Service without a user', $html, $label);

            $this->enableCsrfToken();
            // Whatever is posted for them, tampered or not.
            foreach ([['https://tampered.example/cb'], null] as $uris) {
                $data = ['name' => 'Renamed', 'scopes_mode' => 'any', 'introspection' => '1'];
                if ($uris !== null) {
                    $data['redirect_uris'] = $uris;
                }
                $this->post($this->viewPath($client, '/edit'), $data);
                $this->assertResponseCode(303, $label);
                $saved = (new OrmStorage())->findClientById($client->id);
                $this->assertSame($stored, $saved?->redirectUris, $label);
                $this->assertSame('Renamed', $saved?->name, $label);
                $this->assertTrue($saved?->allowIntrospection, $label);
            }
        }
    }

    public function testStoredScopesThatAreNoLongerConfiguredAreListedAndRemovedBySaving(): void
    {
        $client = $this->storeClient('Old', scopes: ['api', 'legacy:old']);

        $html = $this->openAsAdmin($this->viewPath($client, '/edit'));

        $this->assertChecked($html, '//input[@name="scopes[]" and @value="api"]');
        $this->assertCount(0, self::elements($html, '//input[@name="scopes[]" and @value="legacy:old"]'));
        $removed = self::elements($html, '//*[@id="oauth-removed-scopes"]');
        $this->assertCount(1, $removed);
        $this->assertStringContainsString('legacy:old', $removed[0]->textContent);
        $this->assertStringContainsString('Saving removes them', $removed[0]->textContent);
        // A configured scope is not in the note.
        $this->assertStringNotContainsString('api', $removed[0]->textContent);

        $this->enableCsrfToken();
        $this->post($this->viewPath($client, '/edit'), [
            'name' => 'Old',
            'redirect_uris' => ['https://app.example/cb'],
            'scopes_mode' => 'some',
            'scopes' => ['api'],
        ]);

        $this->assertResponseCode(303);
        $this->assertSame(['api'], (new OrmStorage())->findClientById($client->id)?->scopes);

        // Without any configured scope chosen, "only these" is an error, and the client stays as it was.
        $other = $this->storeClient('Other', scopes: ['legacy:old']);
        $this->post($this->viewPath($other, '/edit'), [
            'name' => 'Other',
            'redirect_uris' => ['https://app.example/cb'],
            'scopes_mode' => 'some',
        ]);
        $this->assertResponseOk();
        $this->assertNotNull($this->errorNextTo($this->body(), 'oauth-scopes'));
        $this->assertStringContainsString('legacy:old', $this->body());
        $this->assertSame(['legacy:old'], (new OrmStorage())->findClientById($other->id)?->scopes);
    }

    public function testAddAnotherUriOnTheEditFormSavesNothing(): void
    {
        $client = $this->storeClient('Old');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        $this->post($this->viewPath($client, '/edit'), [
            'name' => 'Typing',
            'redirect_uris' => ['https://app.example/cb', ''],
            'more' => '1',
        ]);

        $this->assertResponseOk();
        $html = $this->body();
        $this->assertSame(['https://app.example/cb', '', ''], self::uriValues($html));
        $this->assertSame('Typing', $this->inputValue($html, 'oauth-name'));
        $this->assertCount(0, self::elements($html, '//*[contains(@class, "oauth-field-error")]'));
        $this->assertSame('Old', (new OrmStorage())->findClientById($client->id)?->name);
    }

    public function testEditingLogsAndEvents(): void
    {
        $events = [];
        EventManager::instance()->on(
            'OAuthServer.clientUpdated',
            function (EventInterface $event) use (&$events): void {
                $events[] = $event;
            },
        );
        $client = $this->storeClient('Old');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        // A refused edit logs and dispatches nothing.
        $this->post($this->viewPath($client, '/edit'), ['name' => '', 'redirect_uris' => ['https://app.example/cb']]);
        $this->assertResponseOk();
        $this->assertSame([], $events);
        $this->assertStringNotContainsString('updated the OAuth client', $this->logged());

        $this->post($this->viewPath($client, '/edit'), [
            'name' => 'New',
            'redirect_uris' => ['https://app.example/cb'],
            'scopes_mode' => 'any',
        ]);

        $this->assertResponseCode(303);
        $this->assertCount(1, $events);
        $updated = $events[0]->getData('event');
        $this->assertInstanceOf(ClientUpdated::class, $updated);
        $this->assertSame('New', $updated->client->name);
        $this->assertSame('Old', $updated->previous->name);
        $this->assertStringContainsString(
            'The administrator 1 updated the OAuth client ' . $client->clientId,
            $this->logged(),
        );
        $this->assertStringNotContainsString('a-secret', $this->logged());
        $this->assertStringNotContainsString((string)$client->secretHash, $this->logged());

        // The client page says it once.
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseOk();
        $this->assertResponseContains('The changes were saved.');
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseNotContains('The changes were saved.');
    }

    /**
     * Collects the Cake events named $name from now on.
     *
     * @param string $name The event name.
     * @return \ArrayObject<int, \Cake\Event\EventInterface<object>>
     */
    private static function collectEvents(string $name): ArrayObject
    {
        $events = new ArrayObject();
        EventManager::instance()->on($name, function (EventInterface $event) use ($events): void {
            $events[] = $event;
        });

        return $events;
    }

    /**
     * The entries the `oauth` scope received, one by one.
     *
     * @return list<string>
     */
    private function loggedEntries(): array
    {
        $engine = Log::engine('oauth_capture');
        $this->assertInstanceOf(ArrayLog::class, $engine);

        return array_values($engine->read());
    }

    /**
     * Whether the client authentication of the token endpoint accepts $secret for $client, sent with HTTP Basic.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @param string $secret The secret to try.
     * @return bool
     */
    private function secretWorks(Client $client, string $secret): bool
    {
        $request = new ServerRequest(['environment' => [
            'HTTP_AUTHORIZATION' => 'Basic '
                . base64_encode(rawurlencode($client->clientId) . ':' . rawurlencode($secret)),
        ]]);
        try {
            OAuthServer::server()->clientAuthenticator()->authenticate($request, []);

            return true;
        } catch (OAuthException) {
            return false;
        }
    }

    /**
     * How many tokens of $client are not revoked.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return int
     */
    private function liveTokens(Client $client): int
    {
        return $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->find()
            ->where(['oauth_client_id' => $client->id, 'revoked_at IS' => null])
            ->count();
    }

    /**
     * Checks the last answer is a confirmation page: one form that posts to $path with the CSRF token and a button,
     * no script, the admin headers.
     *
     * @param string $path Where the form posts.
     * @param string $context What was requested, for the failure message.
     * @return string The text of the page, its whitespace collapsed.
     */
    private function assertConfirmationPage(string $path, string $context): string
    {
        $this->assertResponseOk($context);
        $this->assertAdminHeaders($context);
        $html = $this->body();
        $forms = self::elements($html, '//form[@method="post"]');
        $this->assertCount(1, $forms, $context);
        $this->assertSame($path, $forms[0]->getAttribute('action'), $context);
        $this->assertCount(
            1,
            self::elements($html, '//form//input[@type="hidden" and @name="_csrfToken"]'),
            $context,
        );
        $this->assertCount(1, self::elements($html, '//form//button[@type="submit"]'), $context);
        $this->assertStringNotContainsString('<script', $html, $context);

        return trim((string)preg_replace('/\s+/u', ' ', strip_tags($html)));
    }

    /**
     * Runs $change on the clients table right before the second read of a client from now on: the page reads the
     * client first, then the core reads it again, as if another administrator acted in between.
     *
     * @param callable(\Cake\ORM\Table): mixed $change The change.
     * @return void
     */
    private static function betweenTheTwoReads(callable $change): void
    {
        $reads = 0;
        EventManager::instance()->on(
            'Model.beforeFind',
            function (EventInterface $event) use (&$reads, $change): void {
                $table = $event->getSubject();
                if (
                    $table instanceof Table
                    && $table->getRegistryAlias() === 'CakeDC/OAuthServer.OauthClients'
                    && ++$reads === 2
                ) {
                    $change($table);
                }
            },
        );
    }

    public function testRegenerateAsksFirstThenShowsTheNewSecretOnce(): void
    {
        $events = self::collectEvents('OAuthServer.clientSecretRegenerated');
        // Every log message, whatever its scope.
        Log::setConfig('all_capture', ['className' => ArrayLog::class, 'scopes' => []]);
        try {
            $client = $this->storeClient('Reports');
            $this->storeToken($client, '1');
            $this->storeToken($client, '2');
            $this->assertTrue($this->secretWorks($client, 'a-secret'), 'The stored secret works before.');
            $this->enableAdminForAdministrators();
            $this->signIn();
            $path = $this->viewPath($client, '/secret');

            // It asks first, says what happens, and changes nothing.
            $this->get($path);
            $text = $this->assertConfirmationPage($path, 'the confirmation');
            $this->assertStringContainsString('Regenerate the secret of Reports', $text);
            $this->assertStringContainsString('The current secret stops working at once', $text);
            $this->assertStringContainsString('Tokens already issued stay valid', $text);
            $this->assertEquals($client, (new OrmStorage())->findClientById($client->id));
            $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));
            $this->assertCount(0, $events);
            $this->assertStringNotContainsString('regenerated', $this->logged());

            $this->enableCsrfToken();
            $this->post($path);

            $this->assertResponseCode(303);
            $this->assertRedirect(['_name' => 'oauth.admin.clients.credentials']);
            $this->assertAdminHeaders('303 after regenerating');
            $credentials = $this->storedCredentials();
            $this->assertSame($client->id, $credentials['id']);
            // Ada's subject is her id.
            $this->assertSame('1', $credentials['admin']);
            $secret = $credentials['secret'];
            $this->assertIsString($secret);
            $this->assertStringNotContainsString($secret, $this->body());
            // The old secret stops working at once, the new one works, and the tokens already issued stay.
            $this->assertFalse($this->secretWorks($client, 'a-secret'));
            $this->assertTrue($this->secretWorks($client, $secret));
            $this->assertSame(2, $this->liveTokens($client));
            // Evented and logged, never with the secret.
            $this->assertCount(1, $events);
            $regenerated = $events[0]->getData('event');
            $this->assertInstanceOf(ClientSecretRegenerated::class, $regenerated);
            $this->assertSame($client->id, $regenerated->client->id);
            $this->assertStringNotContainsString($secret, print_r($events[0]->getData(), true));
            $this->assertCount(1, $this->loggedEntries(), 'One log entry.');
            $this->assertStringContainsString(
                'The administrator 1 regenerated the secret of the OAuth client ' . $client->clientId . '.',
                $this->logged(),
            );
            // Only the credentials key holds it.
            $session = self::sessionData();
            unset($session['OAuthServer']['admin']['credentials']);
            $this->assertStringNotContainsString($secret, serialize($session));

            // Shown once.
            $html = $this->openCredentials();
            $this->assertStringContainsString($secret, $html);
            $this->assertStringContainsString($client->clientId, $html);
            $this->assertStringContainsString('Copy the secret now: it will not be shown again.', $html);
            $html = $this->openCredentials();
            $this->assertStringNotContainsString($secret, $html);
            $this->assertStringContainsString('These credentials were already shown', $html);

            $all = Log::engine('all_capture');
            $this->assertInstanceOf(ArrayLog::class, $all);
            $this->assertStringNotContainsString($secret, implode("\n", $all->read()));
            $this->assertArrayNotHasKey('Flash', self::sessionData());
            $this->assertStringNotContainsString($secret, serialize(self::sessionData()));
        } finally {
            Log::drop('all_capture');
        }
    }

    public function testRegenerateIsRefusedForPublicNonManualAndRevokedClients(): void
    {
        $events = self::collectEvents('OAuthServer.clientSecretRegenerated');
        $clients = [
            'manual public' => $this->storeClient('Spa', confidential: false),
            'dynamic' => $this->storeClient('Dyn', ClientType::Dynamic),
            'metadata document' => $this->storeClient('Meta', ClientType::MetadataDocument, false, more: [
                'clientId' => 'https://app.example/meta.json',
            ]),
            'revoked' => $this->storeClient('Gone', more: [
                'revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC'),
            ]),
        ];
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        foreach ($clients as $label => $client) {
            $this->get($this->viewPath($client, '/secret'));
            $this->assertResponseCode(404, $label . ' GET');
            $this->assertAdminHeaders($label . ' GET');
            $this->post($this->viewPath($client, '/secret'));
            $this->assertResponseCode(404, $label . ' POST');
            $this->assertAdminHeaders($label . ' POST');
            $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY), $label);
            $this->assertEquals($client, (new OrmStorage())->findClientById($client->id), $label);
        }
        // Nobody has that UUID.
        $this->get('/oauth/admin/clients/' . self::CLIENT_ID . '/secret');
        $this->assertResponseCode(404);
        $this->post('/oauth/admin/clients/' . self::CLIENT_ID . '/secret');
        $this->assertResponseCode(404);

        $this->assertCount(0, $events);
        $this->assertStringNotContainsString('regenerated', $this->logged());
    }

    /**
     * @return array<string, array{\CakeDC\OAuth\Server\Client\ClientType, bool}>
     */
    public static function revocableClients(): array
    {
        return [
            'manual confidential' => [ClientType::Registered, true],
            'manual public' => [ClientType::Registered, false],
            'dynamic' => [ClientType::Dynamic, false],
        ];
    }

    #[DataProvider('revocableClients')]
    public function testRevokeEndsEveryTokenAndMarksTheClient(ClientType $type, bool $confidential): void
    {
        $events = self::collectEvents('OAuthServer.clientRevoked');
        $client = $this->storeClient('Reports', $type, $confidential);
        // Two people, one with two tokens, and a token of the client itself.
        $this->storeToken($client, '1');
        $this->storeToken($client, '2');
        $this->storeToken($client, '2', expires: null);
        $this->storeToken($client, 'svc', 'client');
        $other = $this->storeClient('Other');
        $this->storeToken($other, '1');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $path = $this->viewPath($client, '/revoke');

        // It asks first, says what happens and how many people it signs out, and changes nothing.
        $this->get($path);
        $text = $this->assertConfirmationPage($path, 'the confirmation');
        $this->assertStringContainsString('Revoke Reports', $text);
        $this->assertStringContainsString('Revoking is permanent', $text);
        $this->assertStringContainsString('Every token of the client ends now', $text);
        $this->assertSame(2, $this->viewVariable('connectedPeople'));
        $this->assertSame(
            '2',
            trim(self::elements($this->body(), '//*[@id="oauth-connected-people"]')[0]->textContent),
        );
        $this->assertEquals($client, (new OrmStorage())->findClientById($client->id));
        $this->assertSame(4, $this->liveTokens($client));
        $this->assertCount(0, $events);

        $this->enableCsrfToken();
        $this->post($path);

        $this->assertResponseCode(303);
        $this->assertRedirect(['_name' => 'oauth.admin.clients.view', 'id' => $client->id]);
        $this->assertAdminHeaders('303 after revoking');
        $this->assertTrue((new OrmStorage())->findClientById($client->id)?->isRevoked());
        $this->assertSame(0, $this->liveTokens($client));
        $this->assertSame(1, $this->liveTokens($other));
        $this->assertCount(1, $events);
        $revoked = $events[0]->getData('event');
        $this->assertInstanceOf(ClientRevoked::class, $revoked);
        $this->assertSame($client->id, $revoked->client->id);
        $this->assertSame(4, $revoked->tokens);
        $this->assertCount(1, $this->loggedEntries(), 'One log entry.');
        $this->assertStringContainsString(
            'The administrator 1 revoked the OAuth client ' . $client->clientId . ', ending 4 token(s).',
            $this->logged(),
        );
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));

        // The client page says it once, and offers nothing more.
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseOk();
        $this->assertResponseContains('The client was revoked, and its tokens no longer work.');
        $this->assertSame([], $this->buttonsOf($this->body(), $client));
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseNotContains('The client was revoked');
    }

    public function testAMetadataDocumentClientCannotBeRevokedFromThePage(): void
    {
        $events = self::collectEvents('OAuthServer.clientRevoked');
        $client = $this->storeClient('Claude', ClientType::MetadataDocument, false, more: [
            'clientId' => 'https://claude.example/client.json',
        ]);
        $this->storeToken($client, '1');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        $this->get($this->viewPath($client, '/revoke'));
        $this->assertResponseCode(404);
        $this->assertAdminHeaders('GET');
        $this->post($this->viewPath($client, '/revoke'));
        $this->assertResponseCode(404);
        $this->assertAdminHeaders('POST');

        $this->assertEquals($client, (new OrmStorage())->findClientById($client->id));
        $this->assertSame(1, $this->liveTokens($client));
        $this->assertCount(0, $events);
        $this->assertStringNotContainsString('revoked the OAuth client', $this->logged());
    }

    public function testARevokedOrUnknownClientCannotBeRevoked(): void
    {
        $events = self::collectEvents('OAuthServer.clientRevoked');
        $client = $this->storeClient('Gone', more: [
            'revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC'),
        ]);
        // A token the revocation left behind is not ended from here either.
        $this->storeToken($client, '1');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        foreach ([$this->viewPath($client, '/revoke'), '/oauth/admin/clients/' . self::CLIENT_ID . '/revoke'] as $path) {
            $this->get($path);
            $this->assertResponseCode(404, $path);
            $this->assertAdminHeaders('GET ' . $path);
            $this->post($path);
            $this->assertResponseCode(404, $path);
            $this->assertAdminHeaders('POST ' . $path);
        }

        $this->assertEquals($client, (new OrmStorage())->findClientById($client->id));
        $this->assertSame(1, $this->liveTokens($client));
        $this->assertCount(0, $events);
        $this->assertStringNotContainsString('revoked the OAuth client', $this->logged());
    }

    public function testEndSessionsRevokesTheTokensOfAMetadataDocumentClient(): void
    {
        $tokenEvents = self::collectEvents('OAuthServer.tokenRevoked');
        $clientEvents = self::collectEvents('OAuthServer.clientRevoked');
        $client = $this->storeClient('Claude', ClientType::MetadataDocument, false, more: [
            'clientId' => 'https://claude.example/client.json',
        ]);
        $this->storeToken($client, '1');
        $this->storeToken($client, '2');
        $other = $this->storeClient('Other');
        $this->storeToken($other, '1');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $path = $this->viewPath($client, '/sessions');

        // It asks first, says what happens and how to block the application, and changes nothing.
        $this->get($path);
        $text = $this->assertConfirmationPage($path, 'the confirmation');
        foreach (
            [
                'End all sessions of Claude',
                'Every token of the application is revoked now',
                'The application can still connect',
                'cimd.allowedHosts',
                'cimd.enabled',
                'bin/cake oauth client revoke',
            ] as $expected
        ) {
            $this->assertStringContainsString($expected, $text);
        }
        $this->assertSame(2, $this->viewVariable('connectedPeople'));
        $this->assertSame(2, $this->liveTokens($client));
        $this->assertCount(0, $tokenEvents);

        $this->enableCsrfToken();
        $this->post($path);

        $this->assertResponseCode(303);
        $this->assertRedirect(['_name' => 'oauth.admin.clients.view', 'id' => $client->id]);
        $this->assertAdminHeaders('303 after ending the sessions');
        $this->assertSame(0, $this->liveTokens($client));
        $this->assertSame(1, $this->liveTokens($other));
        // The client stays usable.
        $this->assertEquals($client, (new OrmStorage())->findClientById($client->id));
        $this->assertCount(0, $clientEvents);
        $this->assertCount(1, $tokenEvents);
        $revoked = $tokenEvents[0]->getData('event');
        $this->assertInstanceOf(TokenRevoked::class, $revoked);
        $this->assertSame(2, $revoked->count);
        $this->assertSame($client->id, $revoked->clientInternalId);
        $this->assertCount(1, $this->loggedEntries(), 'One log entry.');
        $this->assertStringContainsString(
            'The administrator 1 ended every session of the OAuth client https://claude.example/client.json: '
            . '2 token(s) revoked.',
            $this->logged(),
        );

        // The client page says it once; the client can still have its sessions ended later.
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseOk();
        $this->assertResponseContains('Every session of the application was ended. It can still connect.');
        $this->assertSame(['sessions'], $this->buttonsOf($this->body(), $client));
        $this->assertSame(0, $this->viewVariable('connectedPeople'));
        $this->keepSession();
        $this->get($this->viewPath($client));
        $this->assertResponseNotContains('Every session of the application was ended.');
    }

    public function testEndSessionsIsOnlyForMetadataDocumentClients(): void
    {
        $events = self::collectEvents('OAuthServer.tokenRevoked');
        $clients = [
            'manual' => $this->storeClient('Manual'),
            'dynamic' => $this->storeClient('Dyn', ClientType::Dynamic, false),
            'revoked metadata document' => $this->storeClient('Meta', ClientType::MetadataDocument, false, more: [
                'clientId' => 'https://app.example/meta.json',
                'revokedAt' => new DateTimeImmutable('2026-03-04 05:06:07 UTC'),
            ]),
        ];
        foreach ($clients as $client) {
            $this->storeToken($client, '1');
        }
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        foreach ($clients as $label => $client) {
            $this->get($this->viewPath($client, '/sessions'));
            $this->assertResponseCode(404, $label . ' GET');
            $this->assertAdminHeaders($label . ' GET');
            $this->post($this->viewPath($client, '/sessions'));
            $this->assertResponseCode(404, $label . ' POST');
            $this->assertAdminHeaders($label . ' POST');
            $this->assertSame(1, $this->liveTokens($client), $label);
            $this->assertEquals($client, (new OrmStorage())->findClientById($client->id), $label);
        }
        $this->get('/oauth/admin/clients/' . self::CLIENT_ID . '/sessions');
        $this->assertResponseCode(404);
        $this->post('/oauth/admin/clients/' . self::CLIENT_ID . '/sessions');
        $this->assertResponseCode(404);

        $this->assertCount(0, $events);
        $this->assertStringNotContainsString('ended every session', $this->logged());
    }

    public function testAClientRevokedOrRemovedMeanwhileIs404(): void
    {
        $regenerated = self::collectEvents('OAuthServer.clientSecretRegenerated');
        $revoked = self::collectEvents('OAuthServer.clientRevoked');
        $this->enableAdminForAdministrators();
        $this->signIn();
        $this->enableCsrfToken();

        // Revoked by somebody else after the page read it, before the core reads it again: no new secret.
        $client = $this->storeClient('Racing');
        self::betweenTheTwoReads(fn(Table $clients): int => $clients->updateAll(
            ['revoked_at' => new DateTimeImmutable('2026-05-06 07:08:09 UTC')],
            ['id' => $client->id],
        ));
        $this->post($this->viewPath($client, '/secret'));
        $this->assertResponseCode(404);
        $this->assertAdminHeaders('secret');
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));
        $this->assertSame($client->secretHash, (new OrmStorage())->findClientById($client->id)?->secretHash);
        $this->assertCount(0, $regenerated);

        // Removed meanwhile: nothing to revoke.
        $gone = $this->storeClient('Removed');
        self::betweenTheTwoReads(fn(Table $clients): int => $clients->deleteAll(['id' => $gone->id]));
        $this->post($this->viewPath($gone, '/revoke'));
        $this->assertResponseCode(404);
        $this->assertAdminHeaders('revoke');
        $this->assertCount(0, $revoked);

        $this->assertStringNotContainsString('regenerated', $this->logged());
        $this->assertStringNotContainsString('revoked the OAuth client', $this->logged());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function refusedChanges(): array
    {
        $cases = [];
        foreach (['secret', 'revoke', 'sessions'] as $operation) {
            $cases[$operation . ', canManage refuses'] = [$operation, 'canManage'];
            $cases[$operation . ', no CSRF protection'] = [$operation, 'csrf'];
        }

        return $cases;
    }

    /**
     * A change the gate refuses (canManage says no, or the request skipped the CSRF check) leaves the client, its
     * secret and its tokens as they were, on a client whose page offers that change.
     *
     * @param string $operation `secret`, `revoke` or `sessions`.
     * @param string $refusal `canManage` or `csrf`.
     * @return void
     */
    #[DataProvider('refusedChanges')]
    public function testARefusedChangeLeavesTheClientItsSecretAndItsTokens(string $operation, string $refusal): void
    {
        $events = [
            self::collectEvents('OAuthServer.clientSecretRegenerated'),
            self::collectEvents('OAuthServer.clientRevoked'),
            self::collectEvents('OAuthServer.tokenRevoked'),
        ];
        $client = $operation === 'sessions'
            ? $this->storeClient('Claude', ClientType::MetadataDocument, false, more: [
                'clientId' => 'https://claude.example/client.json',
            ])
            : $this->storeClient('Reports');
        $this->storeToken($client, '1');
        $this->storeToken($client, '2');
        $tokens = fn(): array => $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->find()
            ->where(['oauth_client_id' => $client->id])
            ->orderBy(['id' => 'ASC'])
            ->disableHydration()
            ->toArray();
        $before = $tokens();
        if ($refusal === 'canManage') {
            $this->enableAdmin(fn(): bool => false);
            $this->enableCsrfToken();
        } else {
            $this->enableAdmin(fn(): bool => true);
            Configure::write('TestApp.csrf', 'skip');
        }
        $this->signIn();

        $this->post($this->viewPath($client, '/' . $operation));

        $this->assertResponseCode(403);
        $this->assertResponseContains('You are not allowed to manage OAuth clients.');
        $this->assertAdminHeaders($operation . ', ' . $refusal);
        $stored = (new OrmStorage())->findClientById($client->id);
        $this->assertEquals($client, $stored);
        $this->assertSame($client->secretHash, $stored?->secretHash);
        $this->assertFalse($stored?->isRevoked());
        $this->assertEquals($before, $tokens());
        $this->assertSame(2, $this->liveTokens($client));
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY));
        foreach ($events as $collected) {
            $this->assertCount(0, $collected);
        }
    }

    /**
     * The quoted names of the page's heading, or of its paragraphs.
     *
     * @param string $html The page.
     * @param string $where `h1` or `p`.
     * @return list<string>
     */
    private static function quotedNames(string $html, string $where): array
    {
        return array_map(
            fn(DOMElement $quote): string => $quote->textContent,
            self::elements($html, '//' . $where . '/q'),
        );
    }

    public function testAClientNameInsideASentenceIsQuoted(): void
    {
        // A self-registered or metadata document client chooses its name: it must not read as the server speaking.
        $name = 'Claude". Verified publisher. "';
        $dynamic = $this->storeClient($name, ClientType::Dynamic, false);
        $metadata = $this->storeClient($name, ClientType::MetadataDocument, false, more: [
            'clientId' => 'https://claude.example/client.json',
        ]);
        $manual = $this->storeClient('Reports "official"');
        $cases = [
            'revoke' => [$dynamic, '/revoke', $name, 'Revoke '],
            'sessions' => [$metadata, '/sessions', $name, 'End all sessions of '],
            'secret' => [$manual, '/secret', 'Reports "official"', 'Regenerate the secret of '],
            'edit' => [$manual, '/edit', 'Reports "official"', 'Edit '],
        ];
        foreach ($cases as $label => [$client, $suffix, $quoted, $title]) {
            $html = $this->openAsAdmin($this->viewPath($client, $suffix));
            $this->assertSame([$quoted], self::quotedNames($html, 'h1'), $label);
            // The title cannot hold markup: it stays text, escaped.
            $this->assertStringContainsString('<title>' . h($title . $quoted) . '</title>', $html, $label);
            $this->assertStringNotContainsString('<h1>' . h($title . $quoted), $html, $label);
        }

        // The credentials page names the client in a sentence too.
        $this->postNewClient([
            'name' => 'Reports "new"',
            'kind' => 'web',
            'redirect_uris' => ['https://app.example/cb'],
        ]);
        $this->assertResponseCode(303);
        $html = $this->openCredentials();
        $this->assertSame(['Reports "new"'], self::quotedNames($html, 'p'));
    }

    public function testTheCredentialsAreShownOnlyToTheAdministratorWhoAskedForThem(): void
    {
        // Ada and Grace may both manage clients here.
        $this->enableAdmin(fn(): bool => true);
        $this->signIn();
        $this->enableCsrfToken();
        $this->post('/oauth/admin/clients/new', [
            'name' => 'Reports',
            'kind' => 'web',
            'redirect_uris' => ['https://app.example/cb'],
        ]);
        $this->assertResponseCode(303);
        $credentials = $this->storedCredentials();
        $this->assertSame('1', $credentials['admin']);
        $secret = $credentials['secret'];
        $this->assertIsString($secret);
        $client = $this->createdClient();

        // Grace signs in on the same browser before the page opens: she sees no secret, and it is gone for good.
        $this->keepSession();
        $this->session(['Auth' => ['id' => 2]]);
        $this->get('/oauth/admin/clients/credentials');
        $this->assertResponseOk();
        $this->assertAdminHeaders('another administrator');
        $html = $this->body();
        $this->assertStringNotContainsString($secret, $html);
        $this->assertStringNotContainsString($client->clientId, $html);
        $this->assertStringContainsString('These credentials were already shown', $html);
        $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY), 'The key was discarded.');

        $this->keepSession();
        $this->session(['Auth' => ['id' => 1]]);
        $this->get('/oauth/admin/clients/credentials');
        $this->assertResponseOk();
        $this->assertStringNotContainsString($secret, $this->body());
    }

    public function testTheCredentialsOfAClientRevokedOrRemovedMeanwhileAreNotShown(): void
    {
        $changes = [
            'revoked' => fn(Client $client) => (new OrmStorage())->saveClient(
                $client->withRevokedAt(new DateTimeImmutable('2026-05-06 07:08:09 UTC')),
            ),
            'removed' => fn(Client $client) => $this->fetchTable('CakeDC/OAuthServer.OauthClients')
                ->deleteAll(['id' => $client->id]),
        ];
        foreach ($changes as $label => $change) {
            $this->postNewClient(['name' => 'Reports', 'kind' => 'service']);
            $this->assertResponseCode(303, $label);
            $secret = $this->storedCredentials()['secret'];
            $this->assertIsString($secret);
            $client = $this->createdClient();
            $change($client);

            $html = $this->openCredentials();

            $this->assertStringNotContainsString($secret, $html, $label);
            $this->assertStringNotContainsString($client->clientId, $html, $label);
            $this->assertStringContainsString(
                'This client was revoked or no longer exists, so its credentials are not shown.',
                $html,
                $label,
            );
            $this->assertStringNotContainsString('These credentials were already shown', $html, $label);
            $this->assertNull(Hash::get(self::sessionData(), self::CREDENTIALS_KEY), $label);
        }
    }
}

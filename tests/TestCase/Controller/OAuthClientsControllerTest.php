<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Controller;

use Cake\Core\Configure;
use Cake\Http\ResponseFactory;
use Cake\Http\ServerRequest;
use Cake\Http\StreamFactory;
use Cake\Log\Engine\ArrayLog;
use Cake\Log\Log;
use Cake\Routing\Exception\MissingRouteException;
use Cake\Routing\Router;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Http\HttpResponder;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\OAuthServerPlugin;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\Test\Support\Fixtures;
use CakeDC\OAuthServer\Test\Support\Routed;
use CakeDC\OAuthServer\View\PageCsp;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;

/**
 * The client admin pages: no routes unless enabled, then only for the people `OAuthServer.admin.canManage` accepts,
 * asked on every request, with the page headers on every answer.
 */
class OAuthClientsControllerTest extends TestCase
{
    use IntegrationTestTrait;

    private const CLIENT_ID = '0b5b2a3e-1f6d-4c1e-9a55-3f1f2a8d4c7e';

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
}

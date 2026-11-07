<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Authenticator;

use Authentication\Authenticator\AuthenticationRequiredException;
use Authentication\Identifier\IdentifierCollection;
use Cake\Console\TestSuite\ConsoleIntegrationTestTrait;
use Cake\Core\Configure;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\Authenticator\TokenAuthenticator;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\Test\Support\Fixtures;
use CakeDC\OAuthServer\Test\Support\Routed;
use CakeDC\OAuthServer\TestSuite\OAuthTestTrait;
use InvalidArgumentException;

/**
 * A token is for one resource and works below that resource's path only.
 */
class TokenPathsTest extends TestCase
{
    use ConsoleIntegrationTestTrait;
    use IntegrationTestTrait;
    use OAuthTestTrait;

    protected array $fixtures = Fixtures::ALL;

    protected function setUp(): void
    {
        parent::setUp();
        OAuthServer::reset();
        Configure::delete('TestApp.accountDeleted');
    }

    protected function tearDown(): void
    {
        Configure::delete('TestApp.accountDeleted');
        OAuthServer::reset();
        parent::tearDown();
    }

    /**
     * A 403 from the CSRF middleware, not from anything else.
     */
    private function assertRefusedByCsrf(string $message = ''): void
    {
        $this->assertResponseCode(403, $message);
        $this->assertResponseContains('Missing or incorrect CSRF cookie type.', $message);
    }

    /**
     * Sends the session cookie of a signed in browser with the next request (IntegrationTestTrait's session()
     * keeps the session data but sends no cookie).
     */
    private function withSessionCookie(): void
    {
        $this->cookie((string)session_name(), 'a-browser-session');
    }

    public function testATokenForTheApiCannotPostToASessionRoute(): void
    {
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');
        $this->enableCsrfToken();

        $this->post('/account/delete', ['anything' => 'x']);

        $this->assertResponseCode(401);
        $this->assertHeaderContains('WWW-Authenticate', 'Bearer error="invalid_token"');
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');
    }

    public function testNoCsrfSkipOutsideTheResourcePath(): void
    {
        // The reviewer's probe: no CSRF token at all. It used to run the action as user 1.
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');

        $this->post('/account/delete', ['anything' => 'x']);

        $this->assertRefusedByCsrf();
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');
    }

    public function testASessionCookieDoesNotRescueATokenOutsideItsPath(): void
    {
        $this->session(['Auth' => ['id' => 1]]);
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');
        $this->enableCsrfToken();

        $this->post('/account/delete', ['anything' => 'x']);

        $this->assertResponseCode(401);
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');
    }

    public function testASessionRouteStillWorksWithASessionAndNoToken(): void
    {
        $this->session(['Auth' => ['id' => 1]]);
        $this->enableCsrfToken();

        $this->post('/account/delete', ['anything' => 'x']);

        $this->assertResponseOk();
        $this->assertTrue(Configure::read('TestApp.accountDeleted'));
    }

    public function testTheSameTokenWorksBelowItsResourcePath(): void
    {
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');

        $this->get('/api/me');
        $this->assertResponseOk();
        $this->assertResponseContains('"id":1');

        $this->actAsOAuth(1, ['api'], 'http://localhost/api');
        $this->get('/api/deeper/down');
        $this->assertResponseOk();
        $this->assertResponseContains('"id":1');

        // Trailing slash and duplicate slashes are the same route.
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');
        $this->get('/api/me/');
        $this->assertResponseOk();
    }

    public function testATokenCannotReachASessionRouteWhoseTemplateStartsWithAPlaceholder(): void
    {
        // The reviewer's probe: /{tenant}/account/delete matches /mcp/account/delete with tenant "mcp", a path
        // below the MCP resource. What counts is the route the router picked, and that one is not below /mcp.
        Configure::write('TestApp.tokenAuthenticator', ['resource' => 'http://localhost/mcp']);

        // No CSRF token: the skip no longer applies, so the CSRF check refuses it first.
        $this->actAsOAuth(1, ['content:read'], 'http://localhost/mcp');
        $this->post('/mcp/account/delete', ['x' => '1']);
        $this->assertRefusedByCsrf();
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');

        // With a CSRF token: the authenticator refuses it, outside the resource's routes.
        $this->actAsOAuth(1, ['content:read'], 'http://localhost/mcp');
        $this->enableCsrfToken();
        $this->post('/mcp/account/delete', ['x' => '1']);
        $this->assertResponseCode(401);
        $this->assertHeaderContains('WWW-Authenticate', 'not valid at this address');
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');

        // A session cookie does not rescue it either.
        $this->session(['Auth' => ['id' => 1]]);
        $this->actAsOAuth(1, ['content:read'], 'http://localhost/mcp');
        $this->enableCsrfToken();
        $this->post('/mcp/account/delete', ['x' => '1']);
        $this->assertResponseCode(401);
        $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');
    }

    public function testPathsAtTheRootStillCoverARouteThatStartsWithAPlaceholder(): void
    {
        // Accepting the token everywhere is explicit, and then it is accepted on such a route too.
        Configure::write('TestApp.tokenAuthenticator', ['resource' => 'http://localhost/mcp']);
        Configure::write('OAuthServer.tokenPaths', ['/']);
        OAuthServer::reset();
        $this->actAsOAuth(1, ['content:read'], 'http://localhost/mcp');

        $this->post('/mcp/account/delete', ['x' => '1']);

        $this->assertResponseOk();
        $this->assertResponseContains('deleted 1');
    }

    public function testAValidTokenInsideItsPathsStillSkipsCsrf(): void
    {
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');

        $this->post('/api/deeper/down', ['x' => '1']);

        $this->assertResponseOk();
        $this->assertResponseContains('"id":1');
    }

    public function testATokenOfThisServerThatDoesNotValidateGets401EvenWhenTheBrowserHasASession(): void
    {
        // CSRF is skipped for the bearer token everywhere here, and the session route is outside the token's own
        // paths. The Token authenticator comes first, so it answers the token and the session is never consulted.
        Configure::write('OAuthServer.tokenPaths', ['/']);
        OAuthServer::reset();
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        $this->exec('oauth token revoke --subject 1');

        foreach (['test_at_' . str_repeat('x', 43), $token] as $value) {
            $this->session(['Auth' => ['id' => 1]]);
            $this->withSessionCookie();
            $this->withOAuthToken($value);
            $this->post('/account/delete', ['x' => '1']);

            $this->assertResponseCode(401);
            $this->assertHeaderContains('WWW-Authenticate', 'Bearer error="invalid_token"');
            $this->assertNull(Configure::read('TestApp.accountDeleted'), 'The action must not run.');
        }
    }

    public function testTheRouteThatMatchedMustBeBelowThePathsToo(): void
    {
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), ['resource' => 'http://localhost/mcp']);
        $token = $this->oauthTokenFor(1, ['content:read'], 'http://localhost/mcp');
        $at = fn(string $url, ?string $template): bool => $authenticator->authenticate(
            Routed::request($url, $template)->withHeader('Authorization', 'Bearer ' . $token),
        )->isValid();

        $this->assertTrue($at('/mcp', '/mcp'));
        $this->assertTrue($at('/mcp/tools/call', '/mcp/**'));
        $this->assertTrue($at('/mcp/items/7', '/mcp/items/{id}'));
        $this->assertFalse($at('/mcp/account/delete', '/{tenant}/account/delete'));
        $this->assertFalse($at('/mcp', '/{slug}'));
        $this->assertFalse($at('/mcp/x', '/{controller}/{action}/*'));
        $this->assertFalse($at('/mcp-x/y', '/mcp-{v}/y'));
        // Authentication before routing: there is no route yet, so the token is outside.
        $this->assertFalse($at('/mcp', null));
        $request = Routed::request('/mcp', null)->withHeader('Authorization', 'Bearer ' . $token);
        $authenticator->authenticate($request);
        try {
            $authenticator->unauthorizedChallenge($request);
            $this->fail('A challenge was expected.');
        } catch (AuthenticationRequiredException $e) {
            $this->assertStringContainsString('not valid at this address', $e->getHeaders()['WWW-Authenticate']);
        }
    }

    public function testAnEncodedSlashCannotSmuggleARouteIntoThePath(): void
    {
        foreach (['/api%2Fx/account/delete', '/api%2fx/account/delete'] as $path) {
            $this->actAsOAuth(1, ['api'], 'http://localhost/api');
            $this->post($path, ['anything' => 'x']);
            $this->assertContains($this->_response->getStatusCode(), [401, 403], $path);
            $this->assertNull(Configure::read('TestApp.accountDeleted'), $path);

            $this->actAsOAuth(1, ['api'], 'http://localhost/api');
            $this->enableCsrfToken();
            $this->post($path, ['anything' => 'x']);
            $this->assertResponseCode(401);
            $this->assertNull(Configure::read('TestApp.accountDeleted'), $path);
            $this->_request = [];
        }
    }

    public function testAnEncodedEndpointPathIsStillCsrfChecked(): void
    {
        foreach (['/oauth%2Ftoken', '/oauth%2Frevoke'] as $path) {
            $this->session(['Auth' => ['id' => 1]]);
            $this->post($path, ['x' => '1']);
            $this->assertRefusedByCsrf($path);
        }
    }

    public function testASiblingPathWithTheSamePrefixIsOutside(): void
    {
        $this->actAsOAuth(1, ['api'], 'http://localhost/api');

        $this->get('/apix/me');

        $this->assertResponseCode(401);
        $this->assertHeaderContains('WWW-Authenticate', 'not valid at this address');
    }

    public function testAnonymousRequestsOutsideThePathPassOn(): void
    {
        $this->post('/account/delete');
        $this->assertRefusedByCsrf();

        $this->enableCsrfToken();
        $this->post('/account/delete');
        $this->assertResponseOk();
    }

    public function testForeignBearerTokensOutsideThePathPassOn(): void
    {
        $this->configRequest(['headers' => ['Authorization' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln']]);
        $this->enableCsrfToken();

        $this->get('/login');

        $this->assertResponseOk();
        $this->assertSame('', $this->_response->getHeaderLine('WWW-Authenticate'));
    }

    public function testTheTokenPathsReplaceTheDerivedPath(): void
    {
        Configure::write('OAuthServer.tokenPaths', ['http://localhost/api' => ['/account', '/api/v2/']]);
        OAuthServer::reset();
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), ['resource' => 'http://localhost/api']);
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        // Each path is matched by a static route of its own.
        $at = fn(string $url): bool => $authenticator->authenticate(
            Routed::request($url, $url)->withHeader('Authorization', 'Bearer ' . $token),
        )->isValid();

        $this->assertTrue($at('/account/delete'));
        $this->assertTrue($at('/api/v2/x'));
        $this->assertFalse($at('/api/me'), 'The derived path no longer applies when the resource has token paths.');
        $this->assertFalse($at('/accounts'));
    }

    /**
     * One setting decides where a resource's tokens are accepted, for the authenticator and for csrfSkip() alike:
     * the authenticator's own `paths` option is gone.
     */
    public function testThePathsOptionWasRemoved(): void
    {
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), [
            'resource' => 'http://localhost/api',
            'paths' => ['/api'],
        ]);
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');

        $this->assertFalse($authenticator->authenticate(
            Routed::request('/api/me', '/api/me')->withHeader('Authorization', 'Bearer ' . $token),
        )->isValid());
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('OAuthServer.tokenPaths');
        $authenticator->resolve();
    }

    public function testThePathIncludesTheBaseDirectory(): void
    {
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), ['resource' => 'http://localhost/api']);
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        $request = Routed::request('/api/me', '/api/me')->withHeader('Authorization', 'Bearer ' . $token);

        $this->assertTrue($authenticator->authenticate($request)->isValid());
        // The same routed path under /sub is /sub/api/me, which is not the resource's path /api.
        $this->assertFalse($authenticator->authenticate($request->withAttribute('base', '/sub'))->isValid());
    }

    public function testPathTricksAreOutside(): void
    {
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), ['resource' => 'http://localhost/api']);
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        // The router would pick the API's catch-all route: only the path decides here.
        $at = fn(string $url): bool => $authenticator->authenticate(
            Routed::request($url, '/api/**')->withHeader('Authorization', 'Bearer ' . $token),
        )->isValid();

        $this->assertTrue($at('/%61pi/me'), 'Percent-encoding is decoded like the router does.');
        $this->assertFalse($at('/api/../account/delete'));
        $this->assertFalse($at('/api/%2e%2e/account/delete'));
        $this->assertFalse($at('/API/me'));
    }

    public function testARootResourceNeedsExplicitPaths(): void
    {
        Configure::write('OAuthServer.resources', ['http://localhost' => [
            'name' => 'Whole site',
            'scopes' => ['all' => 'Everything'],
            'defaultScopes' => ['all'],
        ]]);
        OAuthServer::reset();
        $token = $this->oauthTokenFor(1, ['all'], 'http://localhost');
        $request = Routed::request('/account/delete', '/{tenant}/account/delete')
            ->withHeader('Authorization', 'Bearer ' . $token);

        // Built without complaint, it refuses this server's tokens everywhere and oauth check names the setting.
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), []);
        $this->assertFalse($authenticator->authenticate($request)->isValid());
        try {
            $authenticator->resolve();
            $this->fail('A root resource without token paths must be refused.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('OAuthServer.tokenPaths', $e->getMessage());
            $this->assertStringContainsString('host root', $e->getMessage());
        }

        Configure::write('OAuthServer.tokenPaths', ['/']);
        OAuthServer::reset();
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), []);
        $this->assertTrue($authenticator->authenticate($request)->isValid());
    }

    public function testInvalidTokenPathsRefuseTheTokens(): void
    {
        $token = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        $settings = Configure::read('OAuthServer');
        foreach ([[], ['api'], [''], [1], ['/a/../b'], 'api', ['http://localhost/api' => []]] as $paths) {
            Configure::write('OAuthServer.tokenPaths', $paths);
            $authenticator = new TokenAuthenticator(new IdentifierCollection(), ['resource' => 'http://localhost/api']);
            $request = Routed::request('/api/me', '/api/me')->withHeader('Authorization', 'Bearer ' . $token);
            $this->assertFalse($authenticator->authenticate($request)->isValid(), json_encode($paths));
            try {
                $authenticator->resolve();
                $this->fail('Refused: ' . json_encode($paths));
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('OAuthServer.tokenPaths', $e->getMessage());
            }
            Configure::write('OAuthServer', $settings);
        }
    }

    /**
     * One authenticator can protect several resources: each request is checked against the resources whose token
     * paths cover it.
     */
    public function testOneAuthenticatorCanProtectSeveralResources(): void
    {
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), [
            'resource' => ['http://localhost/api', 'http://localhost/mcp'],
        ]);
        $api = $this->oauthTokenFor(1, ['api'], 'http://localhost/api');
        $mcp = $this->oauthTokenFor(1, ['content:read'], 'http://localhost/mcp');
        $at = fn(string $url, string $token): bool => $authenticator->authenticate(
            Routed::request($url, $url)->withHeader('Authorization', 'Bearer ' . $token),
        )->isValid();

        $this->assertTrue($at('/api/me', $api));
        $this->assertTrue($at('/mcp/tools', $mcp));
        $this->assertFalse($at('/api/me', $mcp), 'A token is only valid on the paths of its own resource.');
        $this->assertFalse($at('/mcp/tools', $api));
        $this->assertFalse($at('/account', $api));
    }

    /**
     * Where two resources accept tokens, a refused token is refused for its own reason, not for being another
     * resource's.
     */
    public function testARefusalNamesTheReasonOfTheTokensOwnResource(): void
    {
        Configure::write('OAuthServer.tokenPaths', ['/']);
        OAuthServer::reset();
        $authenticator = new TokenAuthenticator(new IdentifierCollection(), [
            'resource' => ['http://localhost/api', 'http://localhost/mcp'],
        ]);
        // Person 3 is deactivated: the core refuses the token after checking its resource.
        $server = OAuthServer::server();
        $mcp = $server->config()->resources->get('http://localhost/mcp');
        $this->assertNotNull($mcp);
        $token = $server->tokenIssuer()->issuePersonal('3', $mcp, ['content:read'], 'test', $server->clock()->now()->modify('+1 hour'))['value'];

        $result = $authenticator->authenticate(
            Routed::request('/api/me', '/api/me')->withHeader('Authorization', 'Bearer ' . $token),
        );

        $this->assertFalse($result->isValid());
        $this->assertSame(['The owner of this access token no longer has access.'], $result->getErrors());
    }
}

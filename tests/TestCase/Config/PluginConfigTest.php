<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Config;

use Cake\Core\Configure;
use Cake\TestSuite\TestCase;
use Cake\Utility\Security;
use CakeDC\OAuth\Server\Config\ServerConfig;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Identity\OrmUserProvider;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionProperty;

class PluginConfigTest extends TestCase
{
    private string $salt;

    protected function setUp(): void
    {
        parent::setUp();
        $this->salt = Security::getSalt();
    }

    protected function tearDown(): void
    {
        Security::setSalt($this->salt);
        parent::tearDown();
    }

    public function testCoreSettingsWithCakeDefaults(): void
    {
        $config = PluginConfig::fromConfigure();
        $server = $config->serverConfig();

        $this->assertInstanceOf(ServerConfig::class, $server);
        $this->assertSame('http://localhost', $server->issuer);
        $this->assertSame(hash('sha256', Security::getSalt() . '|cakedc-oauth-server'), $server->secret);
        $this->assertSame('test', $server->tokenPrefix);
        $this->assertFalse($server->cimdEnabled);
        $this->assertTrue($server->connections);
        $this->assertSame('/oauth', $config->routePrefix());
        $this->assertSame('/.well-known/oauth-authorization-server', $config->metadataPath());
    }

    public function testPluginSettingsAreNotPassedToTheCore(): void
    {
        $config = new PluginConfig([
            'resources' => ['https://example.com/mcp' => ['scopes' => ['a' => 'A']]],
            'issuer' => 'https://example.com',
            'connections' => ['enabled' => false, 'layout' => 'default'],
            'consent' => ['layout' => false],
            'rateLimit' => ['cache' => 'oauth', 'token' => [5, 60]],
            'login' => ['url' => ['controller' => 'Users', 'action' => 'login']],
            'tablePrefix' => 'acme_',
        ]);

        // The core refuses a key it does not know.
        $this->assertFalse($config->serverConfig()->connections);
        $this->assertSame([5, 60], $config->serverConfig()->rateLimits['token']);
        $this->assertSame('default', $config->connectionsLayout());
        $this->assertFalse($config->consentLayout());
        $this->assertSame('oauth', $config->rateLimitCache());
        $this->assertSame(['controller' => 'Users', 'action' => 'login'], $config->login()['url']);
        $this->assertSame('redirect', $config->login()['redirectParam']);
    }

    public function testTheTablePrefixDefaultsToOauth(): void
    {
        $this->assertSame('oauth_', (new PluginConfig([]))->tablePrefix());
        $this->assertSame('acme_', (new PluginConfig(['tablePrefix' => 'acme_']))->tablePrefix());
        $this->assertSame(str_repeat('a', 20), (new PluginConfig(['tablePrefix' => str_repeat('a', 20)]))->tablePrefix());
    }

    public function testTheTablePrefixIsReadWhenTheRestOfTheConfigurationIsBroken(): void
    {
        $config = new PluginConfig(['tablePrefix' => 'acme_', 'issuer' => 'nope', 'resources' => 'nope']);

        $this->assertSame('acme_', $config->tablePrefix());
    }

    #[DataProvider('invalidTablePrefixes')]
    public function testAnInvalidTablePrefixIsRefused(mixed $prefix): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            '"OAuthServer.tablePrefix" must start with a lowercase letter and have only lowercase letters, digits '
            . 'and "_", 20 characters at most.',
        );

        (new PluginConfig(['tablePrefix' => $prefix]))->tablePrefix();
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidTablePrefixes(): array
    {
        return [
            'empty' => [''],
            'a digit first' => ['1oauth_'],
            'an underscore first' => ['_oauth'],
            'uppercase letters' => ['OAuth_'],
            'a hyphen' => ['oauth-'],
            'a trailing newline' => ["oauth_\n"],
            'a dot' => ['oauth.'],
            'a quote' => ['oauth`'],
            'a letter outside ASCII' => ["oaut\u{127}_"],
            '21 characters' => [str_repeat('a', 21)],
            'null' => [null],
            'a number' => [5],
            'a list' => [['a']],
        ];
    }

    public function testAnInvalidTablePrefixKeepsTheServerFromBeingBuilt(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"OAuthServer.tablePrefix"');

        (new PluginConfig(['tablePrefix' => 'OAuth_']))->validatePluginSettings();
    }

    public function testConnectionsAcceptsABooleanShorthand(): void
    {
        $resources = ['https://example.com/mcp' => ['scopes' => ['a' => 'A']]];
        $off = new PluginConfig(['resources' => $resources, 'issuer' => 'https://example.com', 'connections' => false]);
        $on = new PluginConfig(['resources' => $resources, 'issuer' => 'https://example.com', 'connections' => true]);

        $this->assertFalse($off->serverConfig()->connections);
        $this->assertNull($off->connectionsLayout());
        $this->assertTrue($on->serverConfig()->connections);
        $this->assertNull($on->connectionsLayout());
    }

    public function testPathsComeFromTheCore(): void
    {
        $config = new PluginConfig([
            'resources' => ['https://example.com/base/mcp' => ['scopes' => ['a' => 'A']]],
            'issuer' => 'https://Example.com/base/',
            'routePrefix' => '/auth',
        ]);

        $this->assertSame('/auth', $config->routePrefix());
        $this->assertSame('/.well-known/oauth-authorization-server/base', $config->metadataPath());
    }

    public function testUserProviderDefaults(): void
    {
        $provider = (new PluginConfig(['resources' => []]))->userProvider();

        $this->assertSame(OrmUserProvider::class, $provider['className']);
        $this->assertSame('Users', $provider['table']);
        $this->assertSame('active', $provider['finder']);
        $this->assertNull($provider['canAuthorize']);
    }

    public function testRateLimitCacheCanBeDisabled(): void
    {
        $this->assertSame('default', (new PluginConfig([]))->rateLimitCache());
        $this->assertNull((new PluginConfig(['rateLimit' => ['cache' => null]]))->rateLimitCache());
        $this->assertNull(PluginConfig::fromConfigure()->rateLimitCache());
    }

    public function testRejectsUnknownPluginSettings(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('userProvider.tabel');

        (new PluginConfig(['userProvider' => ['tabel' => 'Users']]))->userProvider();
    }

    public function testInvalidCoreSettingsFailClearly(): void
    {
        Configure::write('OAuthServer.lifetimes', ['acess' => 1]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('acess');
        PluginConfig::fromConfigure()->serverConfig();
    }

    public function testHttpBaseUrlNamesTheSettingToFix(): void
    {
        Configure::write('App.fullBaseUrl', 'http://app.ddev.site');

        try {
            PluginConfig::fromConfigure()->serverConfig();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('App.fullBaseUrl', $e->getMessage());
            $this->assertStringContainsString('OAuthServer.issuer', $e->getMessage());
            $this->assertNotNull($e->getPrevious());
        }
    }

    public function testEmptyBaseUrlNamesTheSettingToFix(): void
    {
        Configure::write('App.fullBaseUrl', '');

        foreach (['serverConfig', 'routePrefix', 'metadataPath'] as $method) {
            try {
                PluginConfig::fromConfigure()->{$method}();
                $this->fail('Expected an exception.');
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('App.fullBaseUrl', $e->getMessage());
            }
        }
    }

    public function testBadConfiguredIssuerNamesTheIssuerSetting(): void
    {
        Configure::write('OAuthServer.issuer', 'http://example.com');

        try {
            PluginConfig::fromConfigure()->serverConfig();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('Fix OAuthServer.issuer', $e->getMessage());
            $this->assertStringNotContainsString('App.fullBaseUrl', $e->getMessage());
        }
    }

    public function testExplicitIssuerAndSecretOverrideTheDefaults(): void
    {
        $secret = str_repeat('s', 40);
        Configure::write('App.fullBaseUrl', 'http://app.ddev.site');
        Configure::write('OAuthServer.issuer', 'https://auth.example.com');
        Configure::write('OAuthServer.secret', $secret);

        $server = PluginConfig::fromConfigure()->serverConfig();

        $this->assertSame('https://auth.example.com', $server->issuer);
        $this->assertSame($secret, $server->secret);
    }

    public function testShortSaltIsRefusedWithoutAConfiguredSecret(): void
    {
        Security::setSalt('too-short');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('OAuthServer.secret');
        PluginConfig::fromConfigure()->serverConfig();
    }

    public function testMissingSaltIsRefusedWithoutAConfiguredSecret(): void
    {
        $property = new ReflectionProperty(Security::class, '_salt');
        $property->setValue(null, null);

        try {
            PluginConfig::fromConfigure()->serverConfig();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('Security.salt', $e->getMessage());
        }
    }

    public function testShortSaltIsFineWithAConfiguredSecret(): void
    {
        Security::setSalt('short');
        Configure::write('OAuthServer.secret', str_repeat('k', 32));

        $this->assertSame(str_repeat('k', 32), PluginConfig::fromConfigure()->serverConfig()->secret);
    }

    public function testServerConfigIsBuiltOnce(): void
    {
        $config = PluginConfig::fromConfigure();

        $this->assertSame($config->serverConfig(), $config->serverConfig());
    }

    public function testLayoutsMustBeNamesFalseOrNull(): void
    {
        $this->assertSame('app', (new PluginConfig(['consent' => ['layout' => 'app']]))->consentLayout());
        $this->assertNull((new PluginConfig([]))->consentLayout());

        try {
            (new PluginConfig(['consent' => ['layout' => true]]))->consentLayout();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('OAuthServer.consent.layout', $e->getMessage());
        }
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('OAuthServer.connections.layout');
        (new PluginConfig(['connections' => ['layout' => 1]]))->connectionsLayout();
    }

    public function testAdminIsOffByDefault(): void
    {
        $this->assertSame(
            ['enabled' => false, 'canManage' => null, 'layout' => null],
            (new PluginConfig([]))->admin(),
        );
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function badAdminSettings(): array
    {
        return [
            'unknown key' => [['typo' => 1], 'OAuthServer.admin.typo'],
            'enabled not bool' => [['enabled' => 'yes'], 'OAuthServer.admin.enabled'],
            'canManage not callable' => [['canManage' => 'not callable'], 'OAuthServer.admin.canManage'],
            'layout not a name' => [['layout' => 3], 'OAuthServer.admin.layout'],
        ];
    }

    /**
     * @param array<string, mixed> $admin
     */
    #[DataProvider('badAdminSettings')]
    public function testAdminRejectsAnUnknownKeyAndWrongTypes(array $admin, string $expected): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($expected);
        (new PluginConfig(['admin' => $admin]))->validatePluginSettings();
    }

    public function testAdminEnabledIsReadOnItsOwnAndNeverThrows(): void
    {
        $this->assertFalse((new PluginConfig([]))->adminEnabled());
        $this->assertFalse((new PluginConfig(['admin' => ['enabled' => false]]))->adminEnabled());
        $this->assertTrue((new PluginConfig(['admin' => ['enabled' => true]]))->adminEnabled());
        // The rest of the section may be broken: the routes still go where the pages answer 503.
        $this->assertTrue((new PluginConfig(['admin' => ['enabled' => true, 'typo' => 1]]))->adminEnabled());
        // Only true switches them on.
        foreach (['yes', 1, 'true', null] as $enabled) {
            $this->assertFalse((new PluginConfig(['admin' => ['enabled' => $enabled]]))->adminEnabled());
        }
        $this->assertFalse((new PluginConfig(['admin' => 'on']))->adminEnabled());
    }

    public function testCimdRateLimitPassesThroughToTheCore(): void
    {
        $config = new PluginConfig([
            'resources' => ['https://example.com/mcp' => ['scopes' => ['a' => 'A']]],
            'issuer' => 'https://example.com',
            'rateLimit' => ['cache' => null, 'cimd' => [3, 30]],
        ]);

        $this->assertSame([3, 30], $config->serverConfig()->rateLimits['cimd']);
    }

    public function testUnknownLoginAndConsentSettingsThrow(): void
    {
        try {
            (new PluginConfig(['login' => ['ulr' => '/x']]))->login();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('login.ulr', $e->getMessage());
        }
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('consent.layuot');
        (new PluginConfig(['consent' => ['layuot' => 'x']]))->consentLayout();
    }

    public function testNonCallableSettingsNameTheKey(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('OAuthServer.userProvider.forClient');
        (new PluginConfig(['userProvider' => ['forClient' => 'nope']]))->userProvider();
    }

    public function testBadResourceKeyKeepsTheCoreMessage(): void
    {
        $config = new PluginConfig(['resources' => ['mcp' => ['scopes' => ['a' => 'A']]]]);

        try {
            $config->serverConfig();
            $this->fail('Expected an exception.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('"mcp" is not an absolute URL', $e->getMessage());
            $this->assertStringNotContainsString('App.fullBaseUrl', $e->getMessage());
            $this->assertStringNotContainsString('OAuth issuer', $e->getMessage());
        }
    }

    public function testIssuerCredentialsAreNotLeaked(): void
    {
        foreach (['issuer' => 'https://user:hunter2@example.com', 'base' => 'https://user:hunter2@example.com'] as $kind => $url) {
            if ($kind === 'issuer') {
                Configure::write('OAuthServer.issuer', $url);
            } else {
                Configure::delete('OAuthServer.issuer');
                Configure::write('App.fullBaseUrl', $url);
            }
            try {
                PluginConfig::fromConfigure()->serverConfig();
                $this->fail('Expected an exception.');
            } catch (InvalidArgumentException $e) {
                $this->assertStringNotContainsString('hunter2', $e->getMessage());
                $this->assertStringContainsString('credentials', $e->getMessage());
                $this->assertStringContainsString('https://example.com', $e->getMessage());
                for ($previous = $e->getPrevious(); $previous !== null; $previous = $previous->getPrevious()) {
                    $this->assertStringNotContainsString('hunter2', $previous->getMessage());
                }
            }
        }
    }

    public function testTokenPathsAreNormalizedAndDefaultToTheResourcePaths(): void
    {
        $resources = [
            'https://example.com/mcp' => ['scopes' => ['a' => 'A']],
            'https://example.com/api/v1' => ['scopes' => ['b' => 'B']],
            'https://example.com/' => ['scopes' => ['c' => 'C']],
        ];
        $config = new PluginConfig(['issuer' => 'https://example.com', 'resources' => $resources]);

        // The root resource gets nothing by itself: covering every route is an explicit choice.
        $this->assertSame(
            ['https://example.com/mcp' => ['/mcp'], 'https://example.com/api/v1' => ['/api/v1'], 'https://example.com' => []],
            $config->resourcePaths(),
        );
        $this->assertSame(['/mcp', '/api/v1'], $config->bearerPaths());
        $this->assertSame(['/mcp'], $config->pathsFor('https://example.com/mcp'));
        try {
            $config->pathsFor('https://example.com/');
            $this->fail('A root resource without token paths has none.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('host root', $e->getMessage());
            $this->assertStringContainsString('OAuthServer.tokenPaths', $e->getMessage());
        }

        // A list applies to every resource.
        $config = new PluginConfig(['issuer' => 'https://example.com', 'resources' => $resources,
            'tokenPaths' => ['/rest/', '/a']]);
        $this->assertSame(['/rest', '/a'], $config->pathsFor('https://example.com/mcp'));
        $this->assertSame(['/rest', '/a'], $config->pathsFor('https://example.com/'));
        $this->assertSame(['/rest', '/a'], $config->bearerPaths());

        // A map sets the paths of the resources it names, in any spelling of their identifier; the others keep theirs.
        $config = new PluginConfig(['issuer' => 'https://example.com', 'resources' => $resources,
            'tokenPaths' => ['HTTPS://EXAMPLE.COM/mcp' => ['/mcp', '/tools/'], 'https://example.com/' => ['/']]]);
        $this->assertSame(
            ['https://example.com/mcp' => ['/mcp', '/tools'], 'https://example.com/api/v1' => ['/api/v1'], 'https://example.com' => ['/']],
            $config->resourcePaths(),
        );
        $this->assertSame(['/mcp', '/tools'], $config->pathsFor('https://example.com/mcp'));
    }

    public function testInvalidTokenPathsAreRefused(): void
    {
        $values = [
            [], ['api'], [1], '/api', ['/a/../b'],
            ['https://example.com/unknown' => ['/x']],
            ['https://example.com/a' => []],
            ['https://example.com/a' => '/a'],
            ['https://example.com/a' => ['/a'], 0 => '/b'],
        ];
        foreach ($values as $value) {
            $config = new PluginConfig(['resources' => ['https://example.com/a' => ['scopes' => ['a' => 'A']]],
                'issuer' => 'https://example.com', 'tokenPaths' => $value]);
            try {
                $config->resourcePaths();
                $this->fail('Refused: ' . json_encode($value));
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('OAuthServer.tokenPaths', $e->getMessage());
            }
        }
    }

    public function testTheRemovedUsersPathsSettingNamesItsReplacement(): void
    {
        $config = new PluginConfig(['users' => ['paths' => ['/me']]]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('OAuthServer.tokenPaths');
        $config->validatePluginSettings();
    }

    public function testTheCsrfCookieNameDefaultsToTheMiddlewaresAndIsNotPassedToTheCore(): void
    {
        $this->assertSame('csrfToken', (new PluginConfig([]))->csrfCookieName());

        $config = new PluginConfig([
            'resources' => ['https://example.com/a' => ['scopes' => ['a' => 'A']]],
            'issuer' => 'https://example.com',
            'csrfCookieName' => 'XSRF-TOKEN',
        ]);
        $this->assertSame('XSRF-TOKEN', $config->csrfCookieName());
        // The core refuses unknown keys, so this proves the plugin keeps it.
        $this->assertSame('https://example.com', $config->serverConfig()->issuer);
    }

    public function testAnInvalidCsrfCookieNameIsRefusedLikeAnyInvalidSetting(): void
    {
        foreach (['', 5, ['csrfToken'], 'csrf token', 'csrf;token', 'csrf=token'] as $value) {
            $config = new PluginConfig(['csrfCookieName' => $value]);
            try {
                $config->validatePluginSettings();
                $this->fail('Refused: ' . json_encode($value));
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('OAuthServer.csrfCookieName', $e->getMessage());
            }
        }
    }

    public function testTheCsrfCookieNameCannotBeTheSessionCookie(): void
    {
        $previous = Configure::read('Session.cookie');
        try {
            foreach ([null, 'MYSESSION'] as $cookie) {
                Configure::write('Session.cookie', $cookie);
                $name = $cookie ?? session_name();
                $config = new PluginConfig(['csrfCookieName' => $name]);
                try {
                    $config->validatePluginSettings();
                    $this->fail('Refused: ' . $name);
                } catch (InvalidArgumentException $e) {
                    $this->assertStringContainsString('OAuthServer.csrfCookieName', $e->getMessage());
                    $this->assertStringContainsString('session cookie', $e->getMessage());
                }
            }
        } finally {
            Configure::write('Session.cookie', $previous);
        }
    }
}

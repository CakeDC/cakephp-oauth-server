<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase;

use PHPUnit\Framework\TestCase;

class DocsTest extends TestCase
{
    /**
     * A stable release from Packagist: the plugin alone, Composer brings the core. With the constraint of this line,
     * because the other one is for another CakePHP.
     */
    private const INSTALL = 'composer require cakedc/cakephp-oauth-server:^1.1';

    /**
     * Every Markdown file of the documentation, README first.
     *
     * @return list<string>
     */
    private static function files(): array
    {
        $root = dirname(__DIR__, 2);

        return array_merge([$root . '/README.md'], glob($root . '/docs/*.md') ?: []);
    }

    private static function docs(): string
    {
        $text = '';
        foreach (self::files() as $file) {
            $text .= "\n" . file_get_contents($file);
        }

        return $text;
    }

    /**
     * What each page must mention: the page file name maps to items that have to be on that very page.
     *
     * @return array<string, list<string>>
     */
    private static function owners(): array
    {
        return [
            'configuration.md' => array_merge(
                array_map(fn(string $key): string => '`' . $key . '`', [
                    // Plugin settings.
                    'userProvider', 'className', 'table', 'finder', 'displayField', 'canAuthorize', 'forClient',
                    'scopes', 'login', 'redirectParam', 'identityAttribute', 'consent', 'layout', 'connections',
                    'enabled', 'rateLimit', 'cache', 'users.resource', 'tokenPaths',
                    'csrfCookieName', 'tablePrefix',
                    // Core settings.
                    'issuer', 'secret', 'resources', 'defaultResource', 'routePrefix', 'tokenPrefix', 'lifetimes',
                    'refreshTokens', 'registration', 'cimd', 'clientCredentials', 'introspection',
                    'personalTokens', 'retentionDays', 'refreshReuseGrace', 'personalMax', 'allowPrivateSchemes',
                    'allowedHosts', 'initialAccessToken',
                ]),
                ['rateLimit.cimd', 'rateLimit.introspect', 'family_started_at', 'OAuthServer.admin', 'canManage'],
            ),
            'commands.md' => [
                'oauth client add', 'oauth client list', 'oauth client revoke', 'oauth token revoke',
                'oauth prune', 'oauth check', '--consents', '--subject', '--client', '--redirect-uri',
                '--confidential', '--grant', '--scope', '--introspection', '--native',
                'oauth client edit', 'oauth client secret', '--add-redirect-uri', '--remove-redirect-uri',
                '--any-scope', '--no-introspection',
            ],
            'events.md' => [
                'OAuthServer.tokenIssued', 'OAuthServer.tokenRevoked', 'OAuthServer.consentGranted',
                'OAuthServer.clientRegistered', 'OAuthServer.refreshTokenReused',
                'OAuthServer.authorizationDenied', 'OAuthServer.clientUpdated',
                'OAuthServer.clientSecretRegenerated', 'OAuthServer.clientRevoked', 'client_revoked',
            ],
            'admin.md' => [
                'OAuthServer.admin', 'canManage', 'enabled', 'layout', 'OAuthClients', 'CakeDC/OAuthServer',
                'oauth.admin.clients', 'oauth.admin.clients.add', 'oauth.admin.clients.credentials',
                'oauth.admin.clients.view', 'oauth.admin.clients.edit', 'oauth.admin.clients.secret',
                'oauth.admin.clients.revoke', 'oauth.admin.clients.sessions', 'cimd.allowedHosts',
                'oauth client revoke', 'CsrfProtectionMiddleware', 'templates/OAuthClients',
                'OAuthServer.clientRevoked', 'OAuthServer.tokenRevoked', 'no-store', 'X-Frame-Options',
            ],
            'installation.md' => [
                'OAuthServer::csrfSkip', 'migrations migrate -p CakeDC/OAuthServer', 'CakeDC/OAuthServer.Token',
                '20261017120000_AddOAuthCodesSubjectIndex.php', '20261107120000_AddOAuthTokensRotationSeal.php', '20261208120000_WidenOAuthTokensFamilyIndex.php',
                self::INSTALL,
                'csrfCookieName', 'loginUrl', 'tablePrefix',
            ],
            'protecting-apis.md' => [
                'OAuthServer::token', 'OAuthIdentity', 'CakeDC/OAuthServer.Token', 'resourceMetadataUrl',
                'skipTwoFactorVerify', 'requireIdentity', 'OAuthServer.tokenPaths',
            ],
            'cakedc-users.md' => [
                'OAuthServer::rbacPermissions', 'OAuthServerToken', 'RbacPermissionsProvider',
                'permissions_provider_class', 'Auth.Authenticators', 'CakeDC/Auth.permissions', 'users.resource',
            ],
            'users.md' => ['--consents', 'deleteConsentsBySubject', 'revokeAllForSubject', 'OrmUserProvider'],
            'pages.md' => [
                'templates/plugin/CakeDC/OAuthServer', 'oauth_server.po',
                'clientLabel()', 'declaredName()', 'QuotedName::html', '$notice', 'approvedBefore',
                'webHosts()', 'hasNonWebRedirect()', 'admin.md',
            ],
            'testing.md' => [
                'OAuthTestTrait', 'oauthTokenFor', 'withOAuthToken', 'actAsOAuth', 'OAuthServer::reset',
                'cookie(session_name()', 'oauthReplaceServices', 'tablePrefix',
            ],
            'mcp.md' => ['mcpTokenValidator', 'cakedc/cakephp-mcp', 'mcp/sdk 0.9', 'resource_metadata', 'cookie jar'],
            'deployment.md' => [
                'trustProxy', 'setTrustedProxies', '160.79.104.0/21', 'utf8mb4_bin', 'CHAR(36)',
            ],
            'troubleshooting.md' => ['oauth check', 'OAuthServer::csrfSkip', 'csrfCookieName'],
            'index.md' => ['OAuthServer::server', 'OAuthServer::reset', 'QuotedName', 'oauth.connections', 'admin.md'],
        ];
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function mustBeDocumented(): array
    {
        $cases = [];
        foreach (self::owners() as $page => $items) {
            foreach ($items as $item) {
                $cases[$page . ': ' . $item] = [$page, $item];
            }
        }

        return $cases;
    }

    /**
     * @dataProvider mustBeDocumented
     */
    public function testIsDocumented(string $page, string $item): void
    {
        $text = (string)file_get_contents(dirname(__DIR__, 2) . '/docs/' . $page);
        $this->assertStringContainsString($item, $text, $page . ' must mention ' . $item);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function pages(): array
    {
        $pages = [];
        foreach (glob(dirname(__DIR__, 2) . '/docs/*.md') ?: [] as $file) {
            $pages[basename($file)] = [basename($file)];
        }

        return $pages;
    }

    /**
     * @dataProvider pages
     */
    public function testEveryPageIsLinkedFromTheReadmeAndTheIndex(string $page): void
    {
        $root = dirname(__DIR__, 2);
        $this->assertStringContainsString('docs/' . $page, (string)file_get_contents($root . '/README.md'));
        if ($page !== 'index.md') {
            $this->assertStringContainsString('(' . $page . ')', (string)file_get_contents($root . '/docs/index.md'));
        }
    }

    public function testTheReadmeGivesTheInstallCommand(): void
    {
        $this->assertStringContainsString(
            self::INSTALL,
            (string)file_get_contents(dirname(__DIR__, 2) . '/README.md'),
        );
    }

    /**
     * Both lines say which version is for which CakePHP.
     */
    public function testTheReadmeSaysWhichVersionIsForWhichCakePhp(): void
    {
        $readme = (string)file_get_contents(dirname(__DIR__, 2) . '/README.md');

        $this->assertMatchesRegularExpression(
            '~^\| `1\.x` \| CakePHP 4\.5\.12\+ / 4\.6\.5\+ \| PHP 8\.2 and 8\.3 \|~m',
            $readme,
        );
        $this->assertMatchesRegularExpression('~^\| `2\.x` \| CakePHP 5\.1\.10\+ \| PHP 8\.2\+ \|~m', $readme);
    }

    /**
     * What composer.json requires, as README and installation.md tell it.
     */
    public function testTheRequirementsAreDocumented(): void
    {
        $root = dirname(__DIR__, 2);
        $require = json_decode((string)file_get_contents($root . '/composer.json'), true)['require'];
        $this->assertSame('~8.2.0 || ~8.3.0', $require['php']);
        $this->assertSame('~4.5.12 || ^4.6.5', $require['cakephp/cakephp']);
        $this->assertSame('^2.11.1', $require['cakephp/authentication']);
        $this->assertSame('^3.9', $require['cakephp/migrations']);
        foreach (['/README.md', '/docs/installation.md'] as $page) {
            $text = (string)preg_replace('/\s+/', ' ', (string)file_get_contents($root . $page));
            $this->assertStringContainsString('PHP 8.2 or 8.3', $text, $page);
            $this->assertStringContainsString('CakePHP 4.5.12 or later in 4.5, or 4.6.5 or later', $text, $page);
            $this->assertStringContainsString('`cakephp/authentication` 2.11.1 or later', $text, $page);
            $this->assertStringContainsString('`cakephp/migrations` 3.9 or later', $text, $page);
        }
    }

    /**
     * The pages come from the 2.x line by merge: an example that only works on CakePHP 5 must not slip in.
     *
     * @dataProvider onlyOnCakePhp5
     */
    public function testNoExampleUsesWhatCakePhp4DoesNotHave(string $code): void
    {
        $this->assertStringNotContainsString($code, self::docs());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function onlyOnCakePhp5(): array
    {
        $codes = [
            'SelectQuery', 'orderBy(', 'protected array $', 'public array $', '#[After]', 'BaseMigration',
            'Cake\\I18n\\DateTime', 'replaceRequest(', 'UsersPlugin', 'cakephp-mcp/blob/2.next-cake5',
        ];

        return array_combine($codes, array_map(fn(string $code): array => [$code], $codes));
    }

    public function testEveryExpectedPageExists(): void
    {
        $expected = [
            'index', 'installation', 'configuration', 'users', 'cakedc-users', 'protecting-apis', 'pages',
            'commands', 'events', 'testing', 'mcp', 'deployment', 'security', 'troubleshooting',
        ];
        foreach ($expected as $page) {
            $this->assertFileExists(dirname(__DIR__, 2) . '/docs/' . $page . '.md');
        }
    }

    public function testTheInstallationStepsHaveTheFinderOfTheUsersTable(): void
    {
        // Without it `oauth check` fails and nobody can authorize a client.
        foreach (['/README.md', '/docs/installation.md'] as $page) {
            $this->assertStringContainsString(
                'function findActive(',
                (string)file_get_contents(dirname(__DIR__, 2) . $page),
                $page,
            );
        }
    }

    public function testNoEmDashes(): void
    {
        $this->assertStringNotContainsString("\u{2014}", self::docs());
        $this->assertStringNotContainsString("\u{2014}", $this->changelog());
    }

    public function testNoEnDashes(): void
    {
        $this->assertStringNotContainsString("\u{2013}", self::docs());
        $this->assertStringNotContainsString("\u{2013}", $this->changelog());
    }

    /**
     * Router::url() takes the prefix and the plugin of the current request for an array without them: on the consent
     * and connections pages an example login would be looked for in this plugin, and the page would answer 404.
     */
    public function testTheExampleLoginUrlsDoNotDependOnTheRequest(): void
    {
        preg_match_all('/Router::url\(\[[^\]]*\]\)/', self::docs(), $matches);
        $logins = array_filter($matches[0], fn(string $url): bool => str_contains($url, "'action' => 'login'"));

        $this->assertNotSame([], $logins);
        foreach ($logins as $url) {
            $this->assertStringContainsString("'prefix' => false", $url);
            $this->assertStringContainsString("'plugin' => null", $url);
        }
    }

    public function testNoPageSaysThatClientsSendNoCookies(): void
    {
        // Clients with a cookie jar (httpx in the MCP Python SDK) send back the CSRF cookie, and csrfSkip() allows
        // for it; a page that promises otherwise sends readers looking in the wrong place.
        $this->assertStringNotContainsString('send no cookies', self::docs());
    }

    public function testChangelogHasTheStableRelease(): void
    {
        // This line first, then the history of the CakePHP 5 one.
        $this->assertMatchesRegularExpression('/\A# Changelog\n\n## 1\.2\.1 \((unreleased|\d{4}-\d{2}-\d{2})\)$/m', $this->changelog());
        $this->assertMatchesRegularExpression('/^## 1\.2\.0 \((unreleased|\d{4}-\d{2}-\d{2})\)$/m', $this->changelog());
        $this->assertMatchesRegularExpression('/^## 1\.1\.0 \((unreleased|\d{4}-\d{2}-\d{2})\)$/m', $this->changelog());
        $this->assertMatchesRegularExpression('/^## 2\.0\.0 \((unreleased|\d{4}-\d{2}-\d{2})\)$/m', $this->changelog());
        $this->assertMatchesRegularExpression('/^## 1\.0\.0 \((unreleased|\d{4}-\d{2}-\d{2})\)$/m', $this->changelog());
        $this->assertMatchesRegularExpression('/^## 1\.0\.0-beta1 \(\d{4}-\d{2}-\d{2}\)$/m', $this->changelog());
    }

    /**
     * Settings and methods 1.0.0 removed are named only in the changelog and in upgrade hints, never as current API.
     */
    public function testNoPageDocumentsWhat1Point0Removed(): void
    {
        foreach (['OAuthServer::pageCsp', 'OAuthServer::forRequest', 'csrfSkip($request, $paths)', '@beta'] as $removed) {
            $this->assertStringNotContainsString($removed, self::docs(), $removed);
        }
    }

    private function changelog(): string
    {
        return (string)file_get_contents(dirname(__DIR__, 2) . '/CHANGELOG.md');
    }

    private static function anchor(string $heading): string
    {
        $heading = strtolower(str_replace('`', '', trim($heading)));

        return str_replace(' ', '-', (string)preg_replace('/[^\w\- ]/', '', $heading));
    }

    public function testEveryRelativeLinkAndAnchorResolves(): void
    {
        $core = 'https://github.com/CakeDC/oauth-server/blob/1.x/docs/';
        $coreDir = dirname(__DIR__, 2) . '/vendor/cakedc/oauth-server/docs/';
        $anchors = [];
        $texts = [];
        foreach (array_merge(self::files(), glob($coreDir . '*.md') ?: []) as $file) {
            $text = (string)preg_replace('/```.*?```/s', '', (string)file_get_contents($file));
            $texts[$file] = $text;
            preg_match_all('/^#+\s+(.*)$/m', $text, $matches);
            $anchors[$file] = array_map(self::anchor(...), $matches[1]);
        }
        $checked = 0;
        foreach (self::files() as $file) {
            preg_match_all('/\]\(([^)\s]+)\)/', $texts[$file], $links);
            foreach ($links[1] as $link) {
                [$path, $anchor] = array_pad(explode('#', $link, 2), 2, '');
                if (str_starts_with($link, $core)) {
                    $target = $coreDir . substr($path, strlen($core));
                } elseif (str_starts_with($link, 'http')) {
                    continue;
                } else {
                    $target = $path === '' ? $file : (string)realpath(dirname($file) . '/' . $path);
                }
                $this->assertFileExists($target, basename($file) . ' links to ' . $link);
                if ($anchor !== '' && str_ends_with($target, '.md')) {
                    $this->assertContains($anchor, $anchors[$target] ?? [], basename($file) . ' links to ' . $link);
                }
                $checked++;
            }
        }
        $this->assertGreaterThan(0, $checked);
    }
}

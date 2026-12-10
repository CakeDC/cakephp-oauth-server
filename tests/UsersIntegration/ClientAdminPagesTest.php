<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\UsersIntegration;

use Cake\Core\Configure;
use Cake\Datasource\EntityInterface;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\OAuthServer;

/**
 * The client admin pages behind cakedc/users, set up as docs/admin.md says: the RBAC of cakedc/users decides first,
 * then `OAuthServer.admin.canManage`.
 */
class ClientAdminPagesTest extends TestCase
{
    use IntegrationTestTrait;

    /**
     * The rule docs/admin.md adds at the top of the application's permissions, for the role that manages clients.
     */
    private const RULE = [
        'role' => 'manager',
        'plugin' => 'CakeDC/OAuthServer',
        'controller' => 'OAuthClients',
        'action' => '*',
    ];

    private string $prefix;

    private int $asked = 0;

    protected function setUp(): void
    {
        parent::setUp();
        foreach (['OauthConsents', 'OauthTokens', 'OauthAuthorizationCodes', 'OauthClients'] as $table) {
            $this->fetchTable('CakeDC/OAuthServer.' . $table)->deleteAll([]);
        }
        $this->fetchTable('CakeDC/Users.Users')->deleteAll([]);
        $this->asked = 0;
        $this->enableAdmin(fn(mixed $identity): bool => $identity !== null && ($identity['role'] ?? null) === 'manager');
        $this->prefix = PluginConfig::fromConfigure()->routePrefix();
    }

    protected function tearDown(): void
    {
        Configure::delete('Auth.RbacPolicy.adapter.permissions');
        Configure::delete('OAuthServer.admin');
        OAuthServer::reset();
        parent::tearDown();
    }

    /**
     * Turns the pages on with $canManage, counting how often it is asked.
     *
     * @param callable $canManage The check.
     * @return void
     */
    private function enableAdmin(callable $canManage): void
    {
        Configure::write('OAuthServer.admin', [
            'enabled' => true,
            'canManage' => function (mixed $identity) use ($canManage): bool {
                $this->asked++;

                return $canManage($identity);
            },
        ]);
        OAuthServer::reset();
    }

    /**
     * The RBAC rules: the OAuth endpoint rule, $rules, then the application's own rules
     * (tests/test_app_users/config/permissions.php), which do not open everything to a role.
     *
     * @param list<array<string, mixed>> $rules Rules at the top of the application's list.
     * @return void
     */
    private function permissions(array $rules): void
    {
        $application = require CONFIG . 'permissions.php';
        Configure::write('Auth.RbacPolicy.adapter.permissions', array_merge(
            OAuthServer::rbacPermissions(),
            $rules,
            $application['CakeDC/Auth.permissions'],
        ));
    }

    /**
     * @param string $role Its role.
     * @param bool $superuser Whether it is a superuser.
     * @return \Cake\Datasource\EntityInterface
     */
    private function createUser(string $role, bool $superuser = false): EntityInterface
    {
        $users = $this->fetchTable('CakeDC/Users.Users');

        return $users->saveOrFail($users->newEntity([
            'username' => 'grace',
            'email' => 'grace@example.com',
            'password' => 'secret-password',
            'active' => true,
            'role' => $role,
            'is_superuser' => $superuser,
        ], ['accessibleFields' => ['*' => true]]));
    }

    public function testWithTheDocumentedRuleAManagerReachesTheList(): void
    {
        $this->permissions([self::RULE]);
        $this->session(['Auth' => $this->createUser('manager')]);

        $this->get($this->prefix . '/admin/clients');

        $this->assertResponseOk();
        $this->assertResponseContains('<h1>OAuth clients</h1>');
        $this->assertHeader('Cache-Control', 'no-store');
        $this->assertSame(1, $this->asked, 'RBAC let the request through to canManage.');
    }

    public function testWithoutTheRuleRbacRefusesTheManager(): void
    {
        $this->permissions([]);
        $this->session(['Auth' => $this->createUser('manager')]);

        $this->get($this->prefix . '/admin/clients');

        // cakedc/users' unauthorized handler: back where the person came from, with its message.
        $this->assertRedirect('/');
        $this->assertResponseNotContains('OAuth clients');
        // The session the request closed, as Cake's session assertions read it.
        $this->assertStringContainsString(
            'You are not authorized to access that location.',
            (string)json_encode($_SESSION['Flash'] ?? null),
        );
        $this->assertSame(0, $this->asked, 'RBAC refused before the controller asked canManage.');
    }

    public function testAnAnonymousVisitorGoesToTheUsersLogin(): void
    {
        $this->permissions([self::RULE]);

        $this->get($this->prefix . '/admin/clients?status=revoked');

        $this->assertRedirectContains('/login?redirect=');
        $location = rawurldecode($this->_response->getHeaderLine('Location'));
        $this->assertStringContainsString('/login?redirect=' . $this->prefix . '/admin/clients?status=revoked', $location);
        $this->assertSame(0, $this->asked, 'canManage is only asked about a person.');
    }

    public function testASuperuserNeedsNoRuleOfItsOwn(): void
    {
        // As docs/admin.md says: cakedc/users lets a superuser through RBAC, so canManage is all there is to add.
        // The role is the one `users add_superuser` of cakedc/users 11 gives, which no default rule opens.
        $this->enableAdmin(fn(mixed $identity): bool => $identity !== null && (bool)($identity['is_superuser'] ?? false));
        $this->permissions([]);
        $this->session(['Auth' => $this->createUser('superuser', true)]);

        $this->get($this->prefix . '/admin/clients');

        $this->assertResponseOk();
        $this->assertResponseContains('<h1>OAuth clients</h1>');
        $this->assertSame(1, $this->asked);
    }
}

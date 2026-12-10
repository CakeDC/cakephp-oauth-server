<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Command;

use ArrayObject;
use Cake\Cache\Cache;
use Cake\Console\ConsoleIo;
use Cake\Console\TestSuite\StubConsoleOutput;
use Cake\Core\Configure;
use Cake\Database\Driver\Mysql;
use Cake\Database\Driver\Postgres;
use Cake\Datasource\ConnectionManager;
use Cake\Event\EventInterface;
use Cake\Event\EventManager;
use Cake\Log\Engine\ArrayLog;
use Cake\Log\Log;
use Cake\Routing\Router;
use Cake\TestSuite\TestCase;
use Cake\Utility\Security;
use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Client\GrantType;
use CakeDC\OAuth\Server\Grant\AuthorizationCode;
use CakeDC\OAuth\Server\Grant\Consent;
use CakeDC\OAuth\Server\Support\Time;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuthServer\Command\OAuthCheckCommand;
use CakeDC\OAuthServer\OAuthServer;
use CakeDC\OAuthServer\Test\Support\ConsoleTestTrait;
use CakeDC\OAuthServer\Test\Support\Fixtures;
use CakeDC\OAuthServer\Test\Support\PlainLogger;
use CakeDC\OAuthServer\Test\Support\TableNames;
use DateTimeImmutable;
use ReflectionProperty;

class CommandsTest extends TestCase
{
    use ConsoleTestTrait;

    protected $fixtures = Fixtures::ALL;

    protected function setUp(): void
    {
        parent::setUp();
        OAuthServer::reset();
    }

    protected function tearDown(): void
    {
        // The console runner adds catch-all console engines, which would hide the plugin's own engine
        // from the log tests that run later in the same process.
        foreach (['stdout', 'stderr'] as $name) {
            Log::drop($name);
        }
        parent::tearDown();
        OAuthServer::reset();
    }

    public function testAddsListsAndRevokesClients(): void
    {
        $this->exec(
            'oauth client add "Nightly job" --confidential --grant client_credentials --scope api --introspection',
        );
        $this->assertExitSuccess();
        $this->assertOutputContains('client_id: ');
        $this->assertOutputContains('client_secret: test_cs_');
        preg_match('/client_id: (\S+)/', implode("\n", $this->_out->messages()), $matches);
        $clientId = $matches[1];

        $this->exec('oauth client list');
        $this->assertExitSuccess();
        $this->assertOutputContains('Nightly job');
        $this->assertOutputContains($clientId);

        $this->exec('oauth client revoke ' . $clientId);
        $this->assertExitSuccess();
        $this->assertTrue(OAuthServer::server()->storage()->findClientByClientId($clientId)?->isRevoked());
        $this->exec('oauth client revoke nope');
        $this->assertExitError();
    }

    private function manualClient(bool $confidential = false, ?array $scopes = ['api']): Client
    {
        $result = OAuthServer::server()->clientRegistrar()->create(
            'Editable',
            ['https://app.example.com/cb', 'https://app.example.com/other'],
            $confidential,
            [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
            $scopes,
            false,
        );

        return $result['client'];
    }

    private function stored(Client $client): Client
    {
        $stored = OAuthServer::server()->storage()->findClientByClientId($client->clientId);
        $this->assertNotNull($stored);

        return $stored;
    }

    public function testEditWithNoOptionChangesNothing(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId);

        $this->assertExitSuccess();
        $this->assertOutputContains('Nothing changed');
        $this->assertEquals($client->name, $this->stored($client)->name);
    }

    public function testEditFailsForAnUnknownIdEvenWithoutOptions(): void
    {
        $this->exec('oauth client edit nope');

        $this->assertExitError();
        $this->assertErrorContains('No client with that id.');
        $this->assertOutputNotContains('Nothing changed');
    }

    /**
     * A confidential client with the client credentials grant only (and $grants more), and a redirect URI the core
     * accepts on it.
     *
     * @param list<string> $grants More grant types.
     * @return \CakeDC\OAuth\Server\Client\Client
     */
    private function serviceClient(array $grants = []): Client
    {
        return OAuthServer::server()->clientRegistrar()->create(
            'Service',
            ['https://svc.example.com/cb'],
            true,
            array_merge([GrantType::CLIENT_CREDENTIALS], $grants),
            ['api'],
            false,
        )['client'];
    }

    public function testEditRefusesRedirectUrisForAClientWithoutTheAuthorizationCodeGrant(): void
    {
        $options = [
            '--redirect-uri https://new.example.com/cb',
            '--add-redirect-uri https://new.example.com/cb',
            '--remove-redirect-uri https://svc.example.com/cb',
        ];
        foreach ([[], [GrantType::REFRESH_TOKEN]] as $grants) {
            $client = $this->serviceClient($grants);
            foreach ($options as $option) {
                $this->exec('oauth client edit ' . $client->clientId . ' --name Renamed ' . $option);

                $this->assertExitError($option);
                $this->assertErrorContains('authorization code grant');
                $stored = $this->stored($client);
                $this->assertSame(['https://svc.example.com/cb'], $stored->redirectUris, $option);
                $this->assertSame('Service', $stored->name, $option);
            }

            // Anything else still changes, and the URIs stay.
            $this->exec('oauth client edit ' . $client->clientId . ' --name Renamed');
            $this->assertExitSuccess();
            $this->assertSame('Renamed', $this->stored($client)->name);
            $this->assertSame(['https://svc.example.com/cb'], $this->stored($client)->redirectUris);
        }
    }

    public function testEditChangesTheName(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --name "Renamed"');

        $this->assertExitSuccess();
        $this->assertOutputContains('Renamed');
        $this->assertOutputContains($client->clientId);
        $stored = $this->stored($client);
        $this->assertSame('Renamed', $stored->name);
        $this->assertSame($client->redirectUris, $stored->redirectUris);
        $this->assertSame(['api'], $stored->scopes);
    }

    public function testEditReplacesTheRedirectUris(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --redirect-uri https://new.example.com/a --redirect-uri https://new.example.com/b');

        $this->assertExitSuccess();
        $this->assertSame(['https://new.example.com/a', 'https://new.example.com/b'], $this->stored($client)->redirectUris);
    }

    public function testEditAddsAndRemovesRedirectUrisAfterReplacing(): void
    {
        $client = $this->manualClient();
        $this->exec(
            'oauth client edit ' . $client->clientId
            . ' --redirect-uri https://new.example.com/a --add-redirect-uri https://new.example.com/b'
            . ' --add-redirect-uri https://new.example.com/a --remove-redirect-uri https://new.example.com/a',
        );

        $this->assertExitSuccess();
        $this->assertSame(['https://new.example.com/b'], $this->stored($client)->redirectUris);
    }

    public function testEditAddsToTheStoredRedirectUris(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --add-redirect-uri https://app.example.com/third');

        $this->assertExitSuccess();
        $this->assertSame(
            ['https://app.example.com/cb', 'https://app.example.com/other', 'https://app.example.com/third'],
            $this->stored($client)->redirectUris,
        );
    }

    public function testEditRefusesToRemoveAnAbsentRedirectUri(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --remove-redirect-uri https://nowhere.example.com/x');

        $this->assertExitError();
        $this->assertErrorContains('https://nowhere.example.com/x');
        $this->assertSame($client->redirectUris, $this->stored($client)->redirectUris);
    }

    public function testEditSetsScopesAndAnyScope(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --scope content:read --scope content:write');
        $this->assertExitSuccess();
        $this->assertSame(['content:read', 'content:write'], $this->stored($client)->scopes);

        $this->exec('oauth client edit ' . $client->clientId . ' --any-scope');
        $this->assertExitSuccess();
        $this->assertNull($this->stored($client)->scopes);
    }

    public function testEditRefusesScopeTogetherWithAnyScope(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --scope content:read --any-scope');

        $this->assertExitError();
        $this->assertSame(['api'], $this->stored($client)->scopes);
    }

    public function testEditTogglesIntrospection(): void
    {
        $client = $this->manualClient(true);
        $this->exec('oauth client edit ' . $client->clientId . ' --introspection');
        $this->assertExitSuccess();
        $this->assertTrue($this->stored($client)->allowIntrospection);

        $this->exec('oauth client edit ' . $client->clientId . ' --no-introspection');
        $this->assertExitSuccess();
        $this->assertFalse($this->stored($client)->allowIntrospection);
    }

    public function testEditRefusesBothIntrospectionFlags(): void
    {
        $client = $this->manualClient(true);
        $this->exec('oauth client edit ' . $client->clientId . ' --introspection --no-introspection');

        $this->assertExitError();
        $this->assertFalse($this->stored($client)->allowIntrospection);
    }

    public function testEditPrintsTheCoreMessageForAnInvalidUri(): void
    {
        $client = $this->manualClient();
        $this->exec('oauth client edit ' . $client->clientId . ' --redirect-uri http://evil.example.com/cb');

        $this->assertExitError();
        $this->assertErrorContains('http://evil.example.com/cb');
        $this->assertSame($client->redirectUris, $this->stored($client)->redirectUris);
    }

    public function testEditRefusesAStoredScopeThatIsNoLongerConfiguredUntilTheScopesAreGiven(): void
    {
        $client = $this->manualClient(scopes: ['api', 'content:read']);
        // The api resource goes away: its scope stays on the client.
        Configure::delete('OAuthServer.resources.http://localhost/api');
        OAuthServer::reset();

        $this->exec('oauth client edit ' . $client->clientId . ' --name Renamed');
        $this->assertExitError();
        $this->assertErrorContains('The scope "api" does not exist.');
        $this->assertSame('Editable', $this->stored($client)->name);

        $this->exec('oauth client edit ' . $client->clientId . ' --name Renamed --scope content:read');
        $this->assertExitSuccess();
        $this->assertSame('Renamed', $this->stored($client)->name);
        $this->assertSame(['content:read'], $this->stored($client)->scopes);
    }

    public function testEditFailsForAnUnknownRevokedOrNonManualClient(): void
    {
        $this->exec('oauth client edit nope --name X');
        $this->assertExitError();

        $client = $this->manualClient();
        $this->exec('oauth client revoke ' . $client->clientId);
        $this->exec('oauth client edit ' . $client->clientId . ' --name X');
        $this->assertExitError();
        $this->assertSame('Editable', $this->stored($client)->name);

        // Clients that were not registered by hand: a self-registered one and a metadata document one.
        $dynamic = OAuthServer::server()->clientRegistrar()->register([
            'client_name' => 'Self made',
            'redirect_uris' => ['https://dyn.example.com/cb'],
            'token_endpoint_auth_method' => 'none',
        ])['client'];
        foreach ([$dynamic, $this->metadataDocumentClient()] as $other) {
            $before = $this->stored($other);
            $this->exec('oauth client edit ' . $other->clientId . ' --name X');
            $this->assertExitError($other->type->value);
            $this->assertErrorContains('Only clients registered by hand can be edited.');
            $this->assertEquals($before, $this->stored($other), $other->type->value);
        }
    }

    /**
     * A client described by a metadata document, as the core stores one after fetching it.
     *
     * @return \CakeDC\OAuth\Server\Client\Client
     */
    private function metadataDocumentClient(): Client
    {
        $client = new Client(
            id: Uuid::v4(),
            clientId: 'https://claude.example.com/client.json',
            type: ClientType::MetadataDocument,
            applicationType: ApplicationType::Web,
            name: 'Claude',
            redirectUris: ['https://claude.example.com/cb'],
            grantTypes: [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
            authMethod: ClientAuthMethod::None,
            createdAt: new DateTimeImmutable('2026-01-02 03:04:05 UTC'),
        );
        OAuthServer::server()->storage()->saveClient($client);

        return $client;
    }

    /**
     * Stores a live access token of $client for the person $subject.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @param string $subject The person.
     * @return void
     */
    private function storeToken(Client $client, string $subject): void
    {
        $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->getConnection()->insert(TableNames::of('tokens'), [
            'id' => Uuid::v4(),
            'token_hash' => TokenGenerator::hash(Uuid::v4()),
            'type' => 'access',
            'family_id' => Uuid::v4(),
            'oauth_client_id' => $client->id,
            'subject' => $subject,
            'subject_type' => 'user',
            'resource' => 'http://localhost/mcp',
            'scopes' => '[]',
            'expires_at' => '2999-01-01 00:00:00',
            'revoked_at' => null,
            'created' => '2026-01-01 00:00:00',
            'modified' => '2026-01-01 00:00:00',
        ]);
    }

    private function liveTokens(Client $client): int
    {
        return $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->find()
            ->where(['oauth_client_id' => $client->id, 'revoked_at IS' => null])
            ->count();
    }

    public function testSecretPrintsAWorkingSecretOnce(): void
    {
        $client = $this->manualClient(true);
        $oldHash = $this->stored($client)->secretHash;
        $this->exec('oauth client secret ' . $client->clientId);

        $this->assertExitSuccess();
        $this->assertOutputContains('client_id: ' . $client->clientId);
        $this->assertErrorContains('Store it now: it is not shown again.');
        $this->assertTrue(preg_match('/client_secret: (\S+)/', implode("\n", $this->_out->messages()), $m) === 1);
        $stored = $this->stored($client);
        $this->assertNotSame($oldHash, $stored->secretHash);
        $this->assertSame(hash('sha256', $m[1]), $stored->secretHash);
    }

    public function testSecretRefusesPublicRevokedAndUnknownClients(): void
    {
        $public = $this->manualClient();
        $this->exec('oauth client secret ' . $public->clientId);
        $this->assertExitError();
        $this->assertNull($this->stored($public)->secretHash);

        $confidential = $this->manualClient(true);
        $this->exec('oauth client revoke ' . $confidential->clientId);
        $this->exec('oauth client secret ' . $confidential->clientId);
        $this->assertExitError();

        $this->exec('oauth client secret nope');
        $this->assertExitError();
    }

    public function testRevokeRevokesAMetadataDocumentClient(): void
    {
        // The only way to revoke one: the admin pages end its sessions, never more.
        $client = $this->metadataDocumentClient();
        $this->storeToken($client, '1');
        $this->storeToken($client, '2');

        $this->exec('oauth client revoke ' . $client->clientId);

        $this->assertExitSuccess();
        $this->assertOutputContains('Revoked the client and 2 token(s).');
        $this->assertTrue($this->stored($client)->isRevoked());
        $this->assertSame(0, $this->liveTokens($client));
    }

    public function testRevokingARevokedClientAgainSucceedsWithoutASecondEvent(): void
    {
        $client = $this->manualClient();
        $events = new ArrayObject();
        EventManager::instance()->on('OAuthServer.clientRevoked', function (EventInterface $event) use ($events): void {
            $events[] = $event;
        });
        $this->exec('oauth client revoke ' . $client->clientId);
        $this->assertExitSuccess();
        $revokedAt = $this->stored($client)->revokedAt;
        $this->assertNotNull($revokedAt);

        $this->exec('oauth client revoke ' . $client->clientId);

        $this->assertExitSuccess();
        $this->assertOutputContains('Revoked the client and 0 token(s).');
        $this->assertCount(1, $events);
        $this->assertEquals($revokedAt, $this->stored($client)->revokedAt);
    }

    public function testRevokeDispatchesTheClientRevokedEvent(): void
    {
        $client = $this->manualClient();
        $events = new ArrayObject();
        EventManager::instance()->on('OAuthServer.clientRevoked', function (EventInterface $event) use ($events): void {
            $events[] = $event;
        });
        $this->exec('oauth client revoke ' . $client->clientId);

        $this->assertExitSuccess();
        $this->assertOutputContains('Revoked the client and 0 token(s).');
        $this->assertCount(1, $events);
    }

    public function testAddValidatesItsInput(): void
    {
        $this->exec('oauth client add Bad --grant client_credentials');

        $this->assertExitError();
        $this->assertErrorContains('confidential');
    }

    public function testAddPrintsTheCoreMessageForABadRedirectUri(): void
    {
        $this->exec('oauth client add Bad --redirect-uri http://example.com/cb');

        $this->assertExitError();
        $this->assertErrorContains('http');
    }

    public function testAddRefusesNamesWithInvisibleOrControlCharacters(): void
    {
        $before = OAuthServer::server()->storage()->findClients();
        foreach (["Claude\u{202E}gnp", "\u{200B}\u{200B}", "Cla\u{E0041}ude"] as $name) {
            $this->exec('oauth client add "' . $name . '" --confidential --grant client_credentials');

            $this->assertExitError(bin2hex($name));
            $this->assertErrorContains('visible characters');
        }
        $this->assertEquals($before, OAuthServer::server()->storage()->findClients());

        // Names in other scripts are honest names.
        $this->exec(
            'oauth client add "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}" '
            . '--confidential --grant client_credentials',
        );
        $this->assertExitSuccess();
    }

    public function testRevokingAPersonOrAClientDeletesTheirPendingCodes(): void
    {
        $server = OAuthServer::server();
        $client = $server->clientRegistrar()->create('App', ['https://app.example.com/cb'], false)['client'];
        $other = $server->clientRegistrar()->create('Other', ['https://other.example.com/cb'], false)['client'];
        $now = $server->clock()->now();
        $code = function (string $subject, string $clientId) use ($server, $now): AuthorizationCode {
            $code = new AuthorizationCode(
                id: Uuid::v4(),
                codeHash: TokenGenerator::hash(Uuid::v4()),
                clientInternalId: $clientId,
                subject: $subject,
                redirectUri: 'https://app.example.com/cb',
                resource: 'http://localhost/mcp',
                scopes: ['content:read'],
                codeChallenge: 'challenge',
                expiresAt: Time::plus($now, 60),
                createdAt: $now,
            );
            $server->storage()->saveCode($code);

            return $code;
        };
        $mine = $code('1', $client->id);
        $someoneElses = $code('2', $other->id);
        $ofTheClient = $code('2', $client->id);

        $this->exec('oauth token revoke --subject 1');
        $this->assertExitSuccess();
        $this->assertNull($server->storage()->findCodeByHash($mine->codeHash));
        $this->assertNotNull($server->storage()->findCodeByHash($someoneElses->codeHash));
        $this->assertNotNull($server->storage()->findCodeByHash($ofTheClient->codeHash));

        $this->exec('oauth token revoke --client ' . $client->clientId);
        $this->assertExitSuccess();
        $this->assertNull($server->storage()->findCodeByHash($ofTheClient->codeHash));
        $this->assertNotNull($server->storage()->findCodeByHash($someoneElses->codeHash));
    }

    public function testAddsPublicClientsWithRedirects(): void
    {
        $this->exec(
            'oauth client add "Desktop app" --native --redirect-uri http://127.0.0.1/cb '
            . '--redirect-uri myapp.example:/cb',
        );

        $this->assertExitSuccess();
        $this->assertOutputNotContains('client_secret');
        preg_match('/client_id: (\S+)/', implode("\n", $this->_out->messages()), $matches);
        $client = OAuthServer::server()->storage()->findClientByClientId($matches[1]);
        $this->assertCount(2, $client->redirectUris);
    }

    public function testRevokesTokensOfAPersonOrAClient(): void
    {
        $server = OAuthServer::server();
        $resource = $server->config()->resources->defaultResource();
        $server->tokenIssuer()->issuePersonal(
            '1',
            $resource,
            ['content:read'],
            'a',
            Time::plus($server->clock()->now(), 3600),
        );

        $this->exec('oauth token revoke --subject 1');
        $this->assertExitSuccess();
        $this->assertOutputContains('Revoked 1 token(s).');
        $this->assertOutputNotContains('consent');

        $this->exec('oauth token revoke');
        $this->assertExitError();
        $this->exec('oauth token revoke --client nope');
        $this->assertExitError();
        $this->exec('oauth token revoke --consents');
        $this->assertExitError();
    }

    public function testRevokingASubjectCanAlsoDeleteItsConsents(): void
    {
        $server = OAuthServer::server();
        $result = $server->clientRegistrar()->create('App', ['https://app.example.com/cb'], false);
        $now = $server->clock()->now();
        $resource = $server->config()->resources->defaultResource();
        $server->storage()->saveConsent(new Consent(
            '00000000-0000-4000-8000-000000000001',
            '1',
            $result['client']->id,
            $resource->identifier,
            ['content:read'],
            $now,
            $now,
        ));

        $this->exec('oauth token revoke --subject 1');
        $this->assertOutputNotContains('consent');
        $this->assertCount(1, $server->storage()->findConsentsBySubject('1'));

        $this->exec('oauth token revoke --subject 1 --consents');

        $this->assertExitSuccess();
        $this->assertOutputContains('Revoked 0 token(s).');
        $this->assertOutputContains('Deleted 1 consent(s).');
        $this->assertSame([], $server->storage()->findConsentsBySubject('1'));
    }

    public function testPrunes(): void
    {
        $this->exec('oauth prune');

        $this->assertExitSuccess();
        $this->assertOutputContains('Deleted 0 codes, 0 tokens and 0 clients.');
    }

    public function testCheckPassesOnTheTestApplication(): void
    {
        $this->exec('oauth check');

        $this->assertExitSuccess();
        foreach (['Configuration', 'Tables', 'Users', 'Login URL', 'CSRF', 'RBAC', 'Client metadata documents'] as $check) {
            $this->assertOutputContains('[PASS] ' . $check);
        }
        $this->assertOutputContains('[WARN] Issuer');
        $this->assertOutputContains('[WARN] Rate limiting');
    }

    public function testCheckFailsOnAMisconfiguredUsersTable(): void
    {
        Configure::write('OAuthServer.userProvider.finder', 'nope');

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Users');
    }

    public function testCheckReportsAWeakSecretWithoutCrashing(): void
    {
        $salt = Security::getSalt();
        Security::setSalt('short');
        try {
            $this->exec('oauth check');
        } finally {
            Security::setSalt($salt);
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Secret');
        $this->assertOutputContains('[FAIL] Configuration');
        $this->assertOutputContains('[PASS] Tables');
        $this->assertOutputContains('[WARN] Issuer');
    }

    public function testCheckReportsAMissingSaltLikeAShortOne(): void
    {
        $property = new ReflectionProperty(Security::class, '_salt');
        $salt = Security::getSalt();
        $property->setValue(null, null);
        try {
            $this->exec('oauth check');
        } finally {
            Security::setSalt($salt);
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Secret: OAuthServer.secret is not set and Security.salt is missing');
        $this->assertOutputContains('[FAIL] Configuration: Security.salt is missing');
    }

    public function testCheckReportsAMissingBaseUrlWithoutCrashing(): void
    {
        Configure::write('App.fullBaseUrl', false);

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Issuer');
        $this->assertOutputContains('App.fullBaseUrl');
        $this->assertOutputContains('[PASS] Tables');
    }

    public function testCheckAcceptsAConfiguredSecret(): void
    {
        $salt = Security::getSalt();
        Security::setSalt('short');
        Configure::write('OAuthServer.secret', str_repeat('s', 40));

        try {
            $this->exec('oauth check');
        } finally {
            Security::setSalt($salt);
        }

        $this->assertExitSuccess();
        $this->assertOutputContains('[PASS] Secret');
        $this->assertOutputNotContains(str_repeat('s', 40));
    }

    public function testCheckReportsTheAdminPagesOff(): void
    {
        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Admin pages');
        $this->assertOutputContains('disabled');
    }

    public function testCheckFailsWhenTheAdminPagesHaveNoCanManage(): void
    {
        Configure::write('OAuthServer.admin', ['enabled' => true]);

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Admin pages');
        $this->assertOutputContains('OAuthServer.admin.canManage');
    }

    public function testCheckPassesWithCanManage(): void
    {
        Configure::write('OAuthServer.admin', ['enabled' => true, 'canManage' => fn(): bool => true]);

        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Admin pages');
        $this->assertOutputContains('/admin/clients');
    }

    public function testCheckFailsOnAnInvalidTokenPrefix(): void
    {
        Configure::write('OAuthServer.tokenPrefix', 'Not Valid!');

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Configuration');
    }

    public function testCheckWarnsWhenTheIssuerHasAPath(): void
    {
        Configure::write('OAuthServer.issuer', 'https://example.com/app');

        $this->exec('oauth check');

        $this->assertExitSuccess();
        $this->assertOutputContains('[WARN] Issuer');
        $this->assertOutputContains('has a path');
    }

    public function testCheckCannotVerifyTheBaseWhenItIsDetectedAtRuntime(): void
    {
        // App.base is false in the test bootstrap: Cake detects the directory per request. A subdirectory
        // install is not wrongly accused of a mismatch.
        Configure::write('OAuthServer.issuer', 'https://example.com/app');

        $this->exec('oauth check');

        $this->assertOutputContains('cannot be compared with it on the CLI');
        $this->assertOutputNotContains('differs from App.base');
    }

    public function testCheckComparesTheIssuerPathWithAConfiguredBase(): void
    {
        Configure::write('OAuthServer.issuer', 'https://example.com/app');
        Configure::write('App.base', '/other');
        try {
            $this->exec('oauth check');
        } finally {
            Configure::write('App.base', false);
        }
        $this->assertOutputContains('differs from App.base');

        Configure::write('App.base', '/app');
        try {
            $this->exec('oauth check');
        } finally {
            Configure::write('App.base', false);
        }
        $this->assertOutputNotContains('differs from App.base');
        $this->assertOutputNotContains('cannot be compared');
    }

    public function testCheckAcceptsAnAbsentBaseForARootIssuer(): void
    {
        Configure::write('OAuthServer.issuer', 'https://example.com');

        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Issuer');
        $this->assertOutputNotContains('cannot be compared');
    }

    /**
     * Runs `oauth check` against another application class and returns the output.
     *
     * The command runner of the test trait would build the configured application itself, so the command
     * runs directly.
     */
    private function checkApplication(string $namespace): string
    {
        $out = new StubConsoleOutput();
        Configure::write('App.namespace', $namespace);
        try {
            (new OAuthCheckCommand())->run([], new ConsoleIo($out, new StubConsoleOutput()));
        } finally {
            Configure::write('App.namespace', 'TestApp');
        }

        return implode("\n", $out->messages());
    }

    public function testCheckFailsWhenTheCsrfCallbackSkipsEverything(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\SkipAll');

        $this->assertStringContainsString('[FAIL] CSRF', $output);
        $this->assertStringContainsString('/oauth/authorize', $output);
    }

    public function testCheckRecognisesTheSessionCsrfMiddleware(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\SessionCsrf');

        $this->assertStringContainsString(
            '[PASS] CSRF: the token, register, revoke and introspect endpoints are skipped',
            $output,
        );
    }

    public function testCheckFailsWhenCsrfOrAuthenticationRunsBeforeRoutingWithATokenAuthenticator(): void
    {
        // Every token of this server is refused there.
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\BeforeRouting');

        $this->assertStringContainsString('[FAIL] Middleware', $output);
        $this->assertStringContainsString('CsrfProtectionMiddleware runs before RoutingMiddleware', $output);
        $this->assertStringContainsString('AuthenticationMiddleware runs before RoutingMiddleware', $output);
        $this->assertStringContainsString('the Token authenticator is loaded, so no token of this server works', $output);
    }

    public function testCheckFailsWhenOnlyCsrfRunsBeforeRoutingWithATokenAuthenticator(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\CsrfBeforeRouting');

        $this->assertStringContainsString('[FAIL] Middleware', $output);
        $this->assertStringContainsString('CsrfProtectionMiddleware runs before RoutingMiddleware', $output);
        $this->assertStringNotContainsString('AuthenticationMiddleware runs before', $output);
        $this->assertStringContainsString(
            'every POST, PUT, PATCH or DELETE with a token of this server gets 403',
            $output,
        );
    }

    public function testCheckWarnsWhenCsrfOrAuthenticationRunsBeforeRoutingWithoutATokenAuthenticator(): void
    {
        $output = $this->checkApplication(
            'CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\BeforeRoutingWithoutToken',
        );

        $this->assertStringContainsString('[WARN] Middleware', $output);
        $this->assertStringContainsString('CsrfProtectionMiddleware runs before RoutingMiddleware', $output);
        $this->assertStringContainsString('AuthenticationMiddleware runs before RoutingMiddleware', $output);
        $this->assertStringNotContainsString('[FAIL] Middleware', $output);
    }

    public function testCheckPassesTheMiddlewareOrderAndTheRoutesOfTheTestApplication(): void
    {
        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Middleware');
        $this->assertOutputContains('[PASS] Routes: /oauth/token reaches the plugin');
    }

    public function testCheckFailsWhenAnotherRouteTakesTheTokenEndpoint(): void
    {
        Router::reload();
        Router::createRouteBuilder('/')->connect('/oauth/token', ['controller' => 'Pages', 'action' => 'login']);
        $out = new StubConsoleOutput();
        try {
            (new OAuthCheckCommand())->run([], new ConsoleIo($out, new StubConsoleOutput()));
        } finally {
            Router::reload();
        }

        $this->assertStringContainsString('[FAIL] Routes: /oauth/token', implode("\n", $out->messages()));
    }

    public function testCheckInspectsTheConnectionOfThePluginTables(): void
    {
        // The application keeps the OAuth tables on another connection than `default`.
        ConnectionManager::setConfig('oauth_check_empty', ['url' => 'sqlite:///:memory:']);
        $tables = [];
        foreach (['OauthClients', 'OauthAuthorizationCodes', 'OauthTokens', 'OauthConsents'] as $name) {
            $tables[$name] = $this->getTableLocator()->get('CakeDC/OAuthServer.' . $name);
            $tables[$name]->setConnection(ConnectionManager::get('oauth_check_empty'));
        }
        try {
            $this->exec('oauth check');
        } finally {
            foreach ($tables as $table) {
                $table->setConnection(ConnectionManager::get('default'));
            }
            ConnectionManager::drop('oauth_check_empty');
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Tables: missing ' . TableNames::of('clients'));
        $this->assertOutputContains('connection "oauth_check_empty"');
    }

    public function testCheckNamesTheTablesWithTheConfiguredPrefix(): void
    {
        // Set after migrating: nothing renames the tables.
        Configure::write('OAuthServer.tablePrefix', 'other_');

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains(
            '[FAIL] Tables: missing other_clients, other_authorization_codes, other_tokens, other_consents',
        );
    }

    public function testCheckFailsWhenAUniqueIndexIsMissing(): void
    {
        $connection = ConnectionManager::get('default');
        $driver = $connection->getDriver();
        $tokens = TableNames::of('tokens');
        $connection->execute($driver instanceof Mysql
            ? "DROP INDEX {$tokens}_token_hash ON {$tokens}"
            : "DROP INDEX {$tokens}_token_hash");
        try {
            $this->exec('oauth check');
        } finally {
            $connection->execute("CREATE UNIQUE INDEX {$tokens}_token_hash ON {$tokens} (token_hash)");
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Tables');
        $this->assertOutputContains($tokens . ' (token_hash)');
    }

    public function testCheckWarnsWhenTheTokenFamilyIndexLacksRevokedAt(): void
    {
        $connection = ConnectionManager::get('default');
        $driver = $connection->getDriver();
        $tokens = TableNames::of('tokens');
        $connection->execute($driver instanceof Mysql
            ? "DROP INDEX {$tokens}_family_id_revoked_at ON {$tokens}"
            : "DROP INDEX {$tokens}_family_id_revoked_at");
        $connection->execute("CREATE INDEX {$tokens}_family_id ON {$tokens} (family_id)");
        try {
            $this->exec('oauth check');
        } finally {
            $connection->execute($driver instanceof Mysql
                ? "DROP INDEX {$tokens}_family_id ON {$tokens}"
                : "DROP INDEX {$tokens}_family_id");
            $connection->execute("CREATE INDEX {$tokens}_family_id_revoked_at ON {$tokens} (family_id, revoked_at)");
        }

        $this->assertOutputContains('[WARN] Tables');
        $this->assertOutputContains($tokens . ' (family_id, revoked_at)');
        $this->assertOutputContains('20261208120000_WidenOAuthTokensFamilyIndex.php');
    }

    public function testCheckWarnsWhenTheSubjectIndexOfTheCodesIsMissing(): void
    {
        $connection = ConnectionManager::get('default');
        $driver = $connection->getDriver();
        $codes = TableNames::of('authorization_codes');
        $connection->execute($driver instanceof Mysql
            ? "DROP INDEX {$codes}_subject ON {$codes}"
            : "DROP INDEX {$codes}_subject");
        try {
            $this->exec('oauth check');
        } finally {
            $connection->execute("CREATE INDEX {$codes}_subject ON {$codes} (subject)");
        }

        $this->assertOutputContains('[WARN] Tables');
        $this->assertOutputContains($codes . ' (subject)');
        $this->assertOutputContains(
            'run bin/cake migrations migrate -p CakeDC/OAuthServer, or copy '
            . 'config/Migrations/20261017120000_AddOAuthCodesSubjectIndex.php into the application\'s '
            . 'config/Migrations and run bin/cake migrations migrate',
        );
        $this->assertOutputNotContains('[FAIL] Tables');
    }

    public function testCheckWarnsWithoutCsrfMiddleware(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\NoCsrf');

        $this->assertStringContainsString('[WARN] CSRF: no CsrfProtectionMiddleware in the queue', $output);
    }

    public function testCheckFailsWhenAStatefulAuthenticatorComesBeforeTheTokenAuthenticator(): void
    {
        // A session (or a remember-me cookie, or a form login) tried first would run a request whose bearer token of
        // this server does not validate as the signed in person, and such a request skips CSRF.
        foreach (['SessionFirst' => 'Session', 'FormFirst' => 'Form', 'CookieFirst' => 'Cookie'] as $app => $first) {
            $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\' . $app);

            $this->assertStringContainsString(
                '[FAIL] Authenticators: the ' . $first . ' authenticator comes before the Token authenticator',
                $output,
                $app,
            );
        }
    }

    public function testCheckFailsWhenTheAuthenticatorOrderIsWrongAtAnyTokenPath(): void
    {
        // Token first at /mcp, Session first at /api: the first path alone would pass.
        Configure::write('OAuthServer.tokenPaths', ['/mcp', '/api']);
        try {
            $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\TwoPaths');
        } finally {
            OAuthServer::reset();
        }

        $this->assertStringContainsString(
            '[FAIL] Authenticators: the Session authenticator comes before the Token authenticator at /api',
            $output,
        );
    }

    public function testCheckRefusesTheSessionCookieAsTheCsrfCookie(): void
    {
        Configure::write('OAuthServer.csrfCookieName', session_name());
        try {
            $this->exec('oauth check');
        } finally {
            Configure::delete('OAuthServer.csrfCookieName');
        }

        $this->assertOutputContains('[FAIL] Configuration');
        $this->assertOutputContains('OAuthServer.csrfCookieName');
    }

    public function testCheckFailsWhenTheTokenAuthenticatorSetsTheRemovedHeaderOption(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\TokenHeader');

        $this->assertStringContainsString('[FAIL] Authenticators: the Token authenticator refuses every token', $output);
        $this->assertStringContainsString('sets the "header" option, which 1.0.0 removed', $output);
    }

    public function testCheckWarnsWhenThereIsNoTokenAuthenticator(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\NoToken');

        $this->assertStringContainsString('[WARN] Authenticators: no Token authenticator', $output);
    }

    public function testCheckProbesTheAuthenticatorsAtABearerPath(): void
    {
        $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\ApiOnly');

        $this->assertStringContainsString('[PASS] Authenticators: Token comes before Session', $output);
    }

    public function testCheckPassesTheAuthenticatorOrderOfTheTestApplication(): void
    {
        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Authenticators: Token comes before Session');
    }

    public function testCheckFailsWhenTheTokenAuthenticatorCannotBeBuilt(): void
    {
        Configure::write('OAuthServer.resources', ['http://localhost' => [
            'name' => 'Whole site',
            'scopes' => ['all' => 'Everything'],
        ]]);
        try {
            $output = $this->checkApplication('CakeDC\\OAuthServer\\Test\\Support\\CheckApp\\RootResource');
        } finally {
            OAuthServer::reset();
        }

        $this->assertStringContainsString('[FAIL] Authenticators', $output);
        $this->assertStringContainsString('host root', $output);
    }

    public function testCheckWarnsWhenAStringLoginUrlMatchesNoRoute(): void
    {
        Configure::write('OAuthServer.login.url', '/nowhere/at/all');

        $this->exec('oauth check');
        $this->assertOutputContains('[WARN] Login URL: /nowhere/at/all matches no route or controller');

        Configure::write('OAuthServer.login.url', '/login?x=1');
        $this->exec('oauth check');
        $this->assertOutputContains('[PASS] Login URL: /login?x=1');

        // Another site's login is not ours to route.
        Configure::write('OAuthServer.login.url', 'https://sso.example.com/login');
        $this->exec('oauth check');
        $this->assertOutputContains('[PASS] Login URL: https://sso.example.com/login');
    }

    public function testCheckPassesAHttpsRootIssuer(): void
    {
        Configure::write('OAuthServer.issuer', 'https://example.com');

        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Issuer');
    }

    public function testCheckWarnsWhenCimdHasNoRateLimitCache(): void
    {
        if (!extension_loaded('curl')) {
            $this->markTestSkipped('ext-curl is not installed.');
        }
        Configure::write('OAuthServer.cimd.enabled', true);

        $this->exec('oauth check');

        $this->assertOutputContains('[WARN] Client metadata documents');
        $this->assertOutputContains('no fetch budget');
    }

    public function testCheckPassesCimdWithARateLimitCache(): void
    {
        if (!extension_loaded('curl')) {
            $this->markTestSkipped('ext-curl is not installed.');
        }
        Configure::write('OAuthServer.cimd.enabled', true);
        Configure::write('OAuthServer.rateLimit.cache', 'oauth_check_file');
        Cache::setConfig('oauth_check_file', ['engine' => 'File', 'path' => CACHE . 'oauth_check' . DS]);
        try {
            $this->exec('oauth check');
        } finally {
            Cache::drop('oauth_check_file');
        }

        $this->assertOutputContains('[PASS] Client metadata documents');
        $this->assertOutputContains('[PASS] Rate limiting: cache "oauth_check_file"');
    }

    public function testCheckWarnsWhenTheRateLimitCacheKeepsNothingBetweenRequests(): void
    {
        Configure::write('OAuthServer.rateLimit.cache', 'default');
        Cache::setConfig('oauth_check_null', ['engine' => 'Null']);
        try {
            // The test bootstrap's default cache is an Array engine: it forgets everything after the request.
            $this->exec('oauth check');
            $this->assertOutputContains('[WARN] Rate limiting');
            $this->assertOutputContains('ArrayEngine');

            Configure::write('OAuthServer.rateLimit.cache', 'oauth_check_null');
            $this->exec('oauth check');
            $this->assertOutputContains('[WARN] Rate limiting');
            $this->assertOutputContains('NullEngine');
        } finally {
            Cache::drop('oauth_check_null');
        }
    }

    public function testCheckFailsOnAMissingRateLimitCacheConfiguration(): void
    {
        Configure::write('OAuthServer.rateLimit.cache', 'nope');

        $this->exec('oauth check');

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Rate limiting');
    }

    public function testCheckFailsWhenTheFamilyColumnIsMissing(): void
    {
        $connection = ConnectionManager::get('default');
        $tokens = TableNames::of('tokens');
        $connection->execute("ALTER TABLE {$tokens} DROP COLUMN family_started_at");
        try {
            $this->exec('oauth check');
        } finally {
            $type = $connection->getDriver() instanceof Postgres ? 'TIMESTAMP(0)' : 'DATETIME';
            $connection->execute("ALTER TABLE {$tokens} ADD COLUMN family_started_at {$type} NULL");
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Tables');
        $this->assertOutputContains('family_started_at');
        $this->assertOutputContains(
            'run bin/cake migrations migrate -p CakeDC/OAuthServer, or copy the current plugin migrations into the '
            . 'application (config/Migrations) and run bin/cake migrations migrate',
        );
    }

    public function testCheckFailsWhenTheRotationSealColumnIsMissing(): void
    {
        $connection = ConnectionManager::get('default');
        $tokens = TableNames::of('tokens');
        $connection->execute("ALTER TABLE {$tokens} DROP COLUMN rotation_seal");
        try {
            $this->exec('oauth check');
        } finally {
            $connection->execute("ALTER TABLE {$tokens} ADD COLUMN rotation_seal TEXT NULL");
        }

        $this->assertExitError();
        $this->assertOutputContains('[FAIL] Tables');
        $this->assertOutputContains($tokens . '.rotation_seal');
    }

    public function testCheckReportsTheLoggingEngine(): void
    {
        $this->exec('oauth check');

        $this->assertOutputContains('[PASS] Logging: the "oauth" log engine is configured');
    }

    public function testCheckHintsAtCopyingTheMigrationWhenATableIsMissing(): void
    {
        $connection = ConnectionManager::get('default');
        $consents = TableNames::of('consents');
        $connection->execute("ALTER TABLE {$consents} RENAME TO {$consents}_gone");
        try {
            $this->exec('oauth check');
        } finally {
            $connection->execute("ALTER TABLE {$consents}_gone RENAME TO {$consents}");
        }

        $this->assertExitError();
        // Both ways the installation documents: the plugin's migrations, or copies among the application's own.
        $this->assertOutputContains(
            '[FAIL] Tables: missing ' . $consents . '; run bin/cake migrations migrate -p CakeDC/OAuthServer, or copy '
            . 'the plugin migrations into the application (config/Migrations) and run bin/cake migrations migrate',
        );
    }

    public function testListShowsClientNamesLiterally(): void
    {
        $name = '<error>boom</error> <text-right>x</text-right> tail';
        OAuthServer::server()->clientRegistrar()->create($name, ['https://app.example.com/cb'], false);

        $this->exec('oauth client list');

        $this->assertExitSuccess();
        $this->assertOutputContains($name);
    }

    public function testListShowsTheWebHostsOfAClientBesideItsDeclaredName(): void
    {
        $registrar = OAuthServer::server()->clientRegistrar();
        $registrar->create('Claude', ['https://app.example.com/cb', 'https://other.example.org/cb'], false);
        $registrar->create('Native', ['com.example.app:/cb'], false, applicationType: ApplicationType::Native);
        $registrar->create(
            'Mixed',
            ['https://mixed.example.net/cb', 'com.example.mixed:/cb'],
            false,
            applicationType: ApplicationType::Native,
        );

        $this->exec('oauth client list');

        $this->assertExitSuccess();
        $this->assertOutputContains('Hosts');
        $this->assertOutputContains('app.example.com, other.example.org');
        $this->assertOutputContains('An application on this computer');
        $this->assertOutputContains('mixed.example.net, An application on this computer');
    }

    /**
     * The output of `oauth check` with only these log engines. The command runs directly: booting the plugin
     * registers its own engine.
     *
     * @param array<string, mixed> $engines Log configurations by name.
     */
    private function checkWithLogEngines(array $engines): string
    {
        $saved = [];
        foreach (Log::configured() as $name) {
            $saved[$name] = Log::getConfig($name);
            Log::drop($name);
        }
        $out = new StubConsoleOutput();
        try {
            foreach ($engines as $name => $config) {
                Log::setConfig($name, $config);
            }
            (new OAuthCheckCommand())->run([], new ConsoleIo($out, new StubConsoleOutput()));
        } finally {
            foreach (Log::configured() as $name) {
                Log::drop($name);
            }
            foreach ($saved as $name => $config) {
                Log::setConfig($name, $config);
            }
        }

        return implode("\n", $out->messages());
    }

    public function testCheckWarnsWhenNoEngineHandlesTheOauthScope(): void
    {
        $this->assertStringContainsString('[WARN] Logging', $this->checkWithLogEngines([]));
        // The engines of the application skeleton take only the messages without a scope.
        $this->assertStringContainsString(
            '[WARN] Logging',
            $this->checkWithLogEngines(['error' => ['className' => ArrayLog::class, 'scopes' => false]]),
        );
    }

    public function testCheckNamesTheEngineThatHandlesTheOauthScope(): void
    {
        $engines = [
            ['className' => ArrayLog::class, 'scopes' => ['oauth']],
            ['className' => ArrayLog::class, 'scopes' => []],
            ['className' => ArrayLog::class, 'scopes' => null],
            ['className' => ArrayLog::class],
            new PlainLogger(),
        ];
        foreach ($engines as $number => $engine) {
            $this->assertStringContainsString(
                '[PASS] Logging: the "mine" log engine receives the oauth scope',
                $this->checkWithLogEngines(['mine' => $engine]),
                'engine ' . $number,
            );
        }
    }
}

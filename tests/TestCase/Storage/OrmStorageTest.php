<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Storage;

use Cake\Collection\CollectionInterface;
use Cake\Datasource\ConnectionManager;
use Cake\Event\EventInterface;
use Cake\Log\Engine\ArrayLog;
use Cake\ORM\Locator\LocatorAwareTrait;
use Cake\ORM\Query\SelectQuery;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Grant\Consent;
use CakeDC\OAuth\Server\Storage\StorageInterface;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Testing\StorageContractTestCase;
use CakeDC\OAuth\Server\Token\TokenType;
use CakeDC\OAuthServer\Model\Table\OauthAuthorizationCodesTable;
use CakeDC\OAuthServer\Model\Table\OauthTokensTable;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\Test\Support\TableNames;
use DateTimeImmutable;
use DateTimeZone;
use PDOException;
use Throwable;

/**
 * The core's storage contract, on the plugin's ORM tables (SQLite by default; DB_URL for MySQL or PostgreSQL).
 */
class OrmStorageTest extends StorageContractTestCase
{
    use LocatorAwareTrait;

    /**
     * @return \CakeDC\OAuth\Server\Storage\StorageInterface
     */
    protected function createStorage(): StorageInterface
    {
        foreach (['OauthConsents', 'OauthTokens', 'OauthAuthorizationCodes', 'OauthClients'] as $table) {
            $this->fetchTable('CakeDC/OAuthServer.' . $table)->deleteAll([]);
        }

        return new OrmStorage();
    }

    /**
     * Ids reach storage from the connections form: one that is not shaped like the ids the core generates
     * (invalid UTF-8 on PostgreSQL makes the query itself fail) matches nothing and never reaches the database.
     *
     * @return void
     */
    public function testMalformedIdsMatchNothingWithoutAQuery(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $connection = $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->getConnection();
        $log = new ArrayLog();
        $connection->setLogger($log);
        $connection->enableQueryLogging();
        try {
            foreach (["\xFF\xFE", 'not-a-uuid', '', strtoupper($client->id) . 'x', $client->id . "\n", "' OR '1'='1"] as $id) {
                $this->assertNull($storage->findClientById($id), bin2hex($id));
                $this->assertNull($storage->findTokenById($id), bin2hex($id));
                $this->assertSame([], $storage->findTokensByFamily($id), bin2hex($id));
            }
            $this->assertSame([], $log->read());
            // Control: a well-formed id is looked up.
            $this->assertNotNull($storage->findClientById($client->id));
            $this->assertNotSame([], $log->read());
        } finally {
            $connection->disableQueryLogging();
        }
    }

    /**
     * @return void
     */
    public function testSavingACodeWithAnExistingIdThrowsAndKeepsTheRow(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $code = $this->makeCode($client);
        $storage->saveCode($code);
        $familyId = Uuid::v4();
        $this->assertTrue($storage->consumeCode($code->id, $this->instant(5), $familyId));

        try {
            $storage->saveCode($code);
            $this->fail('A duplicate code id must be rejected');
        } catch (Throwable) {
            // Expected.
        }

        $stored = $storage->findCodeByHash($code->codeHash);
        $this->assertEquals($this->instant(5), $stored?->usedAt);
        $this->assertFalse($storage->consumeCode($code->id, $this->instant(9), $familyId));
    }

    /**
     * @return void
     */
    public function testSavingATokenWithAnExistingIdThrowsAndKeepsTheRow(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $token = $this->makeToken($client);
        $storage->saveToken($token);
        $storage->revokeToken($token->id, $this->instant(7));

        try {
            $storage->saveToken($token);
            $this->fail('A duplicate token id must be rejected');
        } catch (Throwable) {
            // Expected.
        }

        $this->assertEquals($this->instant(7), $storage->findTokenById($token->id)?->revokedAt);
    }

    /**
     * @return void
     */
    public function testAConsentInsertedByARacingRequestIsUpdated(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $table = $this->fetchTable('CakeDC/OAuthServer.OauthConsents');
        $table->getEventManager()->on('Model.beforeSave', function () use ($client, $table): void {
            $table->getEventManager()->off('Model.beforeSave');
            $table->getConnection()->insert(TableNames::of('consents'), [
                'id' => Uuid::v4(),
                'subject' => '42',
                'oauth_client_id' => $client->id,
                'resource' => 'https://example.com/mcp',
                'resource_hash' => hash('sha256', 'https://example.com/mcp'),
                'scopes' => '["old"]',
                'created' => '2026-01-01 00:00:00',
                'modified' => '2026-01-01 00:00:00',
            ]);
        });

        $storage->saveConsent(new Consent(
            Uuid::v4(),
            '42',
            $client->id,
            'https://example.com/mcp',
            ['content:read'],
            $this->instant(100),
            $this->instant(100),
        ));

        $consents = $storage->findConsentsBySubject('42');
        $this->assertCount(1, $consents);
        $this->assertSame(['content:read'], $consents[0]->scopes);
        $this->assertEquals($this->instant(100), $consents[0]->modifiedAt);
    }

    /**
     * Runs $hook once, after prune() selected its candidates and before it deletes the first one.
     *
     * @param callable(): void $hook The work of a concurrent request.
     * @return void
     */
    private function afterPruneSelectsItsCandidates(callable $hook): void
    {
        $table = $this->fetchTable('CakeDC/OAuthServer.OauthClients');
        $table->getEventManager()->on(
            'Model.beforeFind',
            function (EventInterface $event, SelectQuery $query) use ($table, $hook): void {
                $table->getEventManager()->off('Model.beforeFind');
                $query->formatResults(function (CollectionInterface $results) use ($hook): CollectionInterface {
                    $hook();

                    return $results;
                });
            },
        );
    }

    /**
     * A request that uses a pruning candidate after prune() selected it keeps the client: the check is repeated by
     * the statement that claims the client for deletion.
     *
     * @return void
     */
    public function testPruneKeepsAClientUsedAfterItWasSelected(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient(ClientType::Dynamic);
        $storage->saveClient($client);
        $this->afterPruneSelectsItsCandidates(fn() => $storage->touchClient($client->id, $this->instant(10 * 86400)));

        $result = $storage->prune($this->instant(10 * 86400), 2 * 86400, 86400);

        $this->assertSame(0, $result->clients);
        $kept = $storage->findClientById($client->id);
        $this->assertNotNull($kept, 'A client used after it was selected was pruned.');
        $this->assertNull($kept->revokedAt, 'The claim of a kept client must not show.');
    }

    /**
     * A token saved for a pruning candidate after prune() selected it keeps the client and the token.
     *
     * @return void
     */
    public function testPruneKeepsAClientThatGotALiveTokenAfterItWasSelected(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient(ClientType::Dynamic);
        $storage->saveClient($client);
        $token = $this->makeToken($client, TokenType::Refresh, expiresIn: 30 * 86400, createdAt: 10 * 86400);
        $this->afterPruneSelectsItsCandidates(fn() => $storage->saveToken($token));

        $result = $storage->prune($this->instant(10 * 86400), 2 * 86400, 86400);

        $this->assertSame(0, $result->clients);
        $this->assertSame(0, $result->tokens);
        $this->assertNotNull($storage->findClientById($client->id));
        $this->assertNotNull($storage->findTokenById($token->id), 'The new token was deleted with its client.');
    }

    /**
     * @return void
     */
    public function testWritesStoreTheUtcWallTimeOfAnInstantInAnotherZone(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $at = new DateTimeImmutable('2026-03-05 10:00:00', new DateTimeZone('America/Lima'));
        $storage->touchClient($client->id, $at);
        $token = $this->makeToken($client);
        $storage->saveToken($token);
        $storage->touchToken($token->id, $at);

        $connection = $this->fetchTable('CakeDC/OAuthServer.OauthClients')->getConnection();
        $lastUsedAt = fn(string $table, string $id): array => (array)$connection
            ->execute('SELECT last_used_at FROM ' . TableNames::of($table) . ' WHERE id = ?', [$id])
            ->fetch();
        $raw = $lastUsedAt('clients', $client->id);
        $this->assertSame('2026-03-05 15:00:00', substr((string)$raw[0], 0, 19));
        $raw = $lastUsedAt('tokens', $token->id);
        $this->assertSame('2026-03-05 15:00:00', substr((string)$raw[0], 0, 19));
        $this->assertEquals($at, $storage->findTokenById($token->id)?->lastUsedAt);
    }

    public function testARevocationThatLosesADeadlockIsTriedAgain(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $token = $this->makeToken($client);
        $storage->saveToken($token);
        $locator = $this->getTableLocator();
        $locator->remove('CakeDC/OAuthServer.OauthTokens');
        $tokens = new class (['connection' => ConnectionManager::get('test'), 'alias' => 'OauthTokens']) extends OauthTokensTable {
            public int $deadlocks = 1;

            public function updateAll(mixed $fields, mixed $conditions): int
            {
                if ($this->deadlocks-- > 0) {
                    $error = new PDOException('Deadlock found when trying to get lock; try restarting transaction');
                    $error->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock'];

                    throw $error;
                }

                return parent::updateAll($fields, $conditions);
            }
        };
        $locator->set('CakeDC/OAuthServer.OauthTokens', $tokens);

        $this->assertSame(1, (new OrmStorage())->revokeTokenFamily($token->familyId, $this->instant(5)));
        $this->assertSame(-1, $tokens->deadlocks);
        $this->assertNotNull($storage->findTokenById($token->id)?->revokedAt);
    }

    public function testDeletingPendingCodesThatLosesADeadlockIsTriedAgain(): void
    {
        $storage = $this->createStorage();
        $client = $this->makeClient();
        $storage->saveClient($client);
        $storage->saveCode($this->makeCode($client));
        $storage->saveCode($this->makeCode($client, subject: '7'));
        $locator = $this->getTableLocator();
        $locator->remove('CakeDC/OAuthServer.OauthAuthorizationCodes');
        $codes = new class (['connection' => ConnectionManager::get('test'), 'alias' => 'OauthAuthorizationCodes']) extends OauthAuthorizationCodesTable {
            public int $deadlocks = 0;

            public function deleteAll(mixed $conditions): int
            {
                if ($this->deadlocks-- > 0) {
                    $error = new PDOException('Deadlock found when trying to get lock; try restarting transaction');
                    $error->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock'];

                    throw $error;
                }

                return parent::deleteAll($conditions);
            }
        };
        $locator->set('CakeDC/OAuthServer.OauthAuthorizationCodes', $codes);

        $codes->deadlocks = 1;
        $this->assertSame(1, (new OrmStorage())->deleteCodesBySubject('42'));
        $codes->deadlocks = 1;
        $this->assertSame(1, (new OrmStorage())->deleteCodesByClient($client->id));
        $this->assertSame(-1, $codes->deadlocks);
    }
}

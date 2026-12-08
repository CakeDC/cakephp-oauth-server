<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Model\Table;

use Cake\Database\Connection;
use Cake\Database\Driver\Mysql;
use Cake\Database\Driver\Postgres;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\Model\Table\OauthClientsTable;
use CakeDC\OAuthServer\Test\Support\TableNames;
use Migrations\Migrations;
use Throwable;

class TablesTest extends TestCase
{
    private const EMPTY = 'oauth_empty';

    /**
     * The four tables, without the prefix.
     *
     * @var array<string>
     */
    protected array $tables = ['clients', 'authorization_codes', 'tokens', 'consents'];

    protected function tearDown(): void
    {
        $this->dropEmptyDatabase();
        parent::tearDown();
    }

    /**
     * @return \Cake\Database\Connection
     */
    protected function connection(): Connection
    {
        /** @var \Cake\Database\Connection */
        return ConnectionManager::get('test');
    }

    public function testTheMigrationCreatesTheFourTables(): void
    {
        $schema = $this->connection()->getSchemaCollection();
        $tables = $schema->listTables();

        foreach ($this->tables as $table) {
            $this->assertContains(TableNames::of($table), $tables);
        }
        $this->assertContains('parent_id', $schema->describe(TableNames::of('tokens'))->columns());
        $this->assertContains('family_started_at', $schema->describe(TableNames::of('tokens'))->columns());
    }

    /**
     * An application can have an `oauth_clients` table of its own. The migration names the setting to change, and
     * creates nothing.
     */
    public function testTheMigrationNamesTheSettingWhenATableIsTaken(): void
    {
        foreach (['clients', 'consents'] as $suffix) {
            $taken = TableNames::of($suffix);
            $connection = $this->emptyDatabase();
            $connection->execute("CREATE TABLE {$taken} (mine INTEGER)");
            $message = '';
            try {
                (new Migrations())->migrate(['connection' => self::EMPTY, 'plugin' => 'CakeDC/OAuthServer']);
            } catch (Throwable $e) {
                $message = $e->getMessage();
            }

            $this->assertSame(
                'The table "' . $taken . '" already exists and was not created by this migration. If it belongs to '
                . 'your application, set "OAuthServer.tablePrefix" to another prefix and migrate again.',
                $message,
            );
            $names = array_map(TableNames::of(...), $this->tables);
            $created = array_intersect($names, $connection->getSchemaCollection()->listTables());
            $this->assertSame([$taken], array_values($created));
        }
    }

    public function testTheMigrationsUndoWhatTheyCreated(): void
    {
        $connection = $this->emptyDatabase();
        $migrations = new Migrations();
        $options = ['connection' => self::EMPTY, 'plugin' => 'CakeDC/OAuthServer'];
        $names = array_map(TableNames::of(...), $this->tables);

        $migrations->migrate($options);
        $this->assertSame([], array_diff($names, $connection->getSchemaCollection()->listTables()));

        $migrations->rollback($options + ['target' => '0']);
        $this->assertSame([], array_intersect($names, $connection->getSchemaCollection()->listTables()));
    }

    /**
     * A database migrated by 1.0.x gets the family index with `revoked_at`, and gives it back on rollback.
     */
    public function testTheFamilyIndexMigrationReplacesTheOldIndex(): void
    {
        $connection = $this->emptyDatabase();
        $migrations = new Migrations();
        $options = ['connection' => self::EMPTY, 'plugin' => 'CakeDC/OAuthServer'];
        $tokens = TableNames::of('tokens');
        $indexes = function () use ($connection, $tokens): array {
            $table = $connection->getSchemaCollection()->describe($tokens);
            $found = [];
            foreach ($table->indexes() as $name) {
                $found[$name] = $table->getIndex($name)['columns'] ?? null;
            }

            return $found;
        };

        $migrations->migrate($options + ['target' => 20261107120000]);
        $this->assertSame(['family_id'], $indexes()[$tokens . '_family_id'] ?? null);

        $migrations->migrate($options);
        $this->assertArrayNotHasKey($tokens . '_family_id', $indexes());
        $this->assertSame(['family_id', 'revoked_at'], $indexes()[$tokens . '_family_id_revoked_at'] ?? null);

        $migrations->rollback($options + ['target' => 20261107120000]);
        $this->assertArrayNotHasKey($tokens . '_family_id_revoked_at', $indexes());
        $this->assertSame(['family_id'], $indexes()[$tokens . '_family_id'] ?? null);
    }

    /**
     * A connection to a new SQLite database, whatever the suite runs on.
     */
    private function emptyDatabase(): Connection
    {
        $this->dropEmptyDatabase();
        // A file, not ":memory:": cakephp/migrations 4 reconnects (see tests/bootstrap.php).
        ConnectionManager::setConfig(self::EMPTY, ['url' => 'sqlite:///' . $this->emptyFile(), 'cacheMetadata' => false]);

        /** @var \Cake\Database\Connection */
        return ConnectionManager::get(self::EMPTY);
    }

    private function emptyFile(): string
    {
        return TMP . 'oauth-empty-' . getmypid() . '.sqlite';
    }

    private function dropEmptyDatabase(): void
    {
        if (in_array(self::EMPTY, ConnectionManager::configured(), true)) {
            ConnectionManager::drop(self::EMPTY);
        }
        if (is_file($this->emptyFile())) {
            unlink($this->emptyFile());
        }
    }

    public function testTheCoreIndexSetExists(): void
    {
        $schema = $this->connection()->getSchemaCollection();
        // Tables and indexes without the prefix: both take it.
        $expected = [
            'clients' => ['clients_client_id_hash' => ['client_id_hash']],
            'authorization_codes' => [
                'authorization_codes_code_hash' => ['code_hash'],
                'authorization_codes_oauth_client_id' => ['oauth_client_id'],
                'authorization_codes_expires_at' => ['expires_at'],
                // Revoking a person or a connection deletes their pending codes by subject.
                'authorization_codes_subject' => ['subject'],
            ],
            'tokens' => [
                'tokens_token_hash' => ['token_hash'],
                // Revoking a family; on MySQL simultaneous revocations deadlock without `revoked_at` in it.
                'tokens_family_id_revoked_at' => ['family_id', 'revoked_at'],
                'tokens_subject_subject_type' => ['subject', 'subject_type'],
                'tokens_oauth_client_id' => ['oauth_client_id'],
                'tokens_expires_at' => ['expires_at'],
                'tokens_revoked_at' => ['revoked_at'],
            ],
            'consents' => [
                'consents_unique' => ['subject', 'oauth_client_id', 'resource_hash'],
                'consents_oauth_client_id' => ['oauth_client_id'],
            ],
        ];
        foreach ($expected as $table => $indexes) {
            $described = $schema->describe(TableNames::of($table));
            foreach ($indexes as $suffix => $columns) {
                $name = TableNames::of($suffix);
                $found = [];
                foreach ($described->indexes() as $indexName) {
                    $found[$indexName] = $described->getIndex($indexName)['columns'];
                }
                foreach ($described->constraints() as $constraintName) {
                    $constraint = $described->getConstraint($constraintName);
                    if ($constraint['type'] === 'unique') {
                        $found[$constraintName] = $constraint['columns'];
                    }
                }
                $this->assertArrayHasKey($name, $found, "{$table} lacks index {$name}");
                $this->assertSame($columns, $found[$name], "{$table}.{$name} covers other columns");
            }
        }
    }

    public function testIdsAreFixedWidthStringsNeverNativeUuids(): void
    {
        $columns = [
            'clients' => ['id'],
            'authorization_codes' => ['id', 'oauth_client_id', 'family_id'],
            'tokens' => ['id', 'family_id', 'parent_id', 'oauth_client_id'],
            'consents' => ['id', 'oauth_client_id'],
        ];
        $driver = $this->connection()->getDriver();
        foreach ($columns as $suffix => $names) {
            $table = TableNames::of($suffix);
            $described = $this->connection()->getSchemaCollection()->describe($table);
            foreach ($names as $name) {
                $column = $described->getColumn($name);
                $this->assertNotNull($column);
                // Cake reflects MySQL and SQLite CHAR(36) as its string-backed `uuid` type (no length),
                // PostgreSQL CHAR(36) as `string`. The raw checks below tell a real CHAR(36) from a native uuid.
                $this->assertContains($column['type'], ['uuid', 'char', 'string'], "{$table}.{$name}");
                if ($driver instanceof Postgres || $driver instanceof Mysql) {
                    $row = $this->connection()->execute(
                        'SELECT data_type AS dt, character_maximum_length AS len FROM information_schema.columns '
                        . 'WHERE table_name = ? AND column_name = ?'
                        . ($driver instanceof Mysql ? ' AND table_schema = DATABASE()' : ''),
                        [$table, $name],
                    )->fetch('assoc');
                    $this->assertContains($row['dt'], ['char', 'character'], "{$table}.{$name} is {$row['dt']}");
                    $this->assertSame(36, (int)$row['len'], "{$table}.{$name} is not CHAR(36)");
                }
            }
        }
    }

    public function testMysqlTablesAreBinaryCollated(): void
    {
        $driver = $this->connection()->getDriver();
        if (!$driver instanceof Mysql) {
            $this->markTestSkipped('Collation is a MySQL and MariaDB concern.');
        }
        foreach ($this->tables as $table) {
            $row = $this->connection()->execute(
                'SELECT TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
                [TableNames::of($table)],
            )->fetch('assoc');
            $this->assertSame('utf8mb4_bin', $row['TABLE_COLLATION'], $table);
        }
    }

    public function testJsonColumnsRoundTrip(): void
    {
        /** @var \CakeDC\OAuthServer\Model\Table\OauthClientsTable $clients */
        $clients = $this->getTableLocator()->get('CakeDC/OAuthServer.OauthClients');
        $this->assertInstanceOf(OauthClientsTable::class, $clients);
        $now = new FrozenTime('2026-01-01 00:00:00');
        $entity = $clients->newEmptyEntity();
        $clients->patchEntity($entity, [
            'id' => '6f1c2f0a-0000-4000-8000-000000000001',
            'client_id' => 'abc',
            'client_id_hash' => hash('sha256', 'abc'),
            'type' => 'registered',
            'application_type' => 'web',
            'name' => 'App',
            'redirect_uris' => ['https://app.example.com/cb'],
            'grant_types' => ['authorization_code'],
            'scopes' => null,
            'token_endpoint_auth_method' => 'none',
            'allow_introspection' => false,
            'metadata' => ['nested' => ['a' => 1]],
            'created' => $now,
            'modified' => $now,
        ], ['accessibleFields' => ['*' => true]]);
        $clients->saveOrFail($entity);

        $loaded = $clients->get('6f1c2f0a-0000-4000-8000-000000000001');
        $this->assertSame(['https://app.example.com/cb'], $loaded->get('redirect_uris'));
        $this->assertSame(['nested' => ['a' => 1]], $loaded->get('metadata'));
        $this->assertNull($loaded->get('scopes'));
    }

    public function testNoFieldIsMassAssignableAndTheHashesAreHidden(): void
    {
        $hashes = [
            'CakeDC/OAuthServer.OauthClients' => 'secret_hash',
            'CakeDC/OAuthServer.OauthAuthorizationCodes' => 'code_hash',
            'CakeDC/OAuthServer.OauthTokens' => 'token_hash',
            'CakeDC/OAuthServer.OauthConsents' => null,
        ];
        foreach ($hashes as $alias => $hash) {
            $table = $this->getTableLocator()->get($alias);
            // What an admin screen built on these tables would pass from a form.
            $data = ['subject' => 'mallory', 'revoked_at' => null, 'scopes' => ['admin'], 'id' => 'x'];
            if ($hash !== null) {
                $data[$hash] = 'injected';
            }
            $entity = $table->newEntity($data);
            foreach (array_keys($data) as $field) {
                $this->assertFalse($entity->isAccessible($field), "{$alias}.{$field}");
                $this->assertNull($entity->get($field), "{$alias}.{$field}");
            }
            if ($hash === null) {
                continue;
            }
            $entity = $table->newEmptyEntity();
            $entity->set($hash, 'stored-hash');
            $entity->set('name', 'visible');
            $this->assertArrayNotHasKey($hash, $entity->toArray(), $alias);
            $this->assertStringNotContainsString('stored-hash', (string)json_encode($entity), $alias);
        }
    }

    /**
     * The rotation seal holds encrypted token values: never serialized either.
     */
    public function testTheRotationSealIsHidden(): void
    {
        $entity = $this->getTableLocator()->get('CakeDC/OAuthServer.OauthTokens')->newEmptyEntity();
        $entity->set('rotation_seal', 'sealed-pair');
        $entity->set('name', 'visible');

        $this->assertArrayNotHasKey('rotation_seal', $entity->toArray());
        $this->assertStringNotContainsString('sealed-pair', (string)json_encode($entity));
    }
}

<?php
declare(strict_types=1);

use Cake\Core\Configure;
use CakeDC\OAuthServer\Config\PluginConfig;

// cakephp/migrations 4 (CakePHP 5.0 to 5.2) has BaseMigration since 4.5 and AbstractMigration, which needs phinx; 5 only
// has BaseMigration. Extend BaseMigration whenever it can run: AbstractMigration fails there with phinx 0.16.11
// or later. Only the phinx backend of migrations 4 still needs it.
if (!class_exists('CakeDCOAuthServerMigration', false)) {
    class_alias(
        class_exists('Migrations\\AbstractMigration')
        && (!class_exists('Migrations\\BaseMigration') || Configure::read('Migrations.backend') === 'phinx')
            ? 'Migrations\\AbstractMigration'
            : 'Migrations\\BaseMigration',
        'CakeDCOAuthServerMigration',
    );
}

/**
 * The token family index of the core 1.1.0, on `(family_id, revoked_at)` instead of `family_id` alone. On MySQL and
 * MariaDB, without it, simultaneous exchanges of one authorization code make the revocations of different families
 * deadlock, and some of them leave tokens alive that had to be revoked.
 *
 * It does nothing that is done already, so it is safe on a database that has the new index (created from the core's
 * SQL files). Apps that copy plugin migrations into their own config/Migrations can copy this file unchanged.
 */
class WidenOAuthTokensFamilyIndex extends CakeDCOAuthServerMigration
{
    /**
     * @return void
     */
    public function up(): void
    {
        $name = PluginConfig::fromConfigure()->tablePrefix() . 'tokens';
        $table = $this->table($name);
        if (!$table->hasIndexByName($name . '_family_id_revoked_at')) {
            $table->addIndex(['family_id', 'revoked_at'], ['name' => $name . '_family_id_revoked_at'])->update();
        }
        if ($table->hasIndexByName($name . '_family_id')) {
            $table->removeIndexByName($name . '_family_id')->update();
        }
    }

    /**
     * @return void
     */
    public function down(): void
    {
        $name = PluginConfig::fromConfigure()->tablePrefix() . 'tokens';
        $table = $this->table($name);
        if (!$table->hasIndexByName($name . '_family_id')) {
            $table->addIndex(['family_id'], ['name' => $name . '_family_id'])->update();
        }
        if ($table->hasIndexByName($name . '_family_id_revoked_at')) {
            $table->removeIndexByName($name . '_family_id_revoked_at')->update();
        }
    }
}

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
 * An index on the `subject` of the authorization codes table, as in the core's schema/*.sql: revoking a person or
 * one of their connections deletes the codes they have not exchanged yet by subject.
 *
 * It only adds an index, so it is safe on a database that already has it (created from the core's SQL files).
 * Apps that copy plugin migrations into their own config/Migrations can copy this file unchanged.
 */
class AddOAuthCodesSubjectIndex extends CakeDCOAuthServerMigration
{
    /**
     * @return void
     */
    public function up(): void
    {
        $name = PluginConfig::fromConfigure()->tablePrefix() . 'authorization_codes';
        $table = $this->table($name);
        if (!$table->hasIndexByName($name . '_subject')) {
            $table->addIndex(['subject'], ['name' => $name . '_subject'])->update();
        }
    }

    /**
     * @return void
     */
    public function down(): void
    {
        $name = PluginConfig::fromConfigure()->tablePrefix() . 'authorization_codes';
        $table = $this->table($name);
        if ($table->hasIndexByName($name . '_subject')) {
            $table->removeIndexByName($name . '_subject')->update();
        }
    }
}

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
 * The column `rotation_seal` of the tokens table, which cakedc/oauth-server 1.0.0 added: on a refresh token issued
 * by a rotation, the values of its pair encrypted with the rotated token, so that concurrent refreshes get the same
 * pair.
 *
 * It only adds a nullable column, so it is safe on a database that already has it (created from the core's SQL
 * files). Apps that copy plugin migrations into their own config/Migrations can copy this file unchanged.
 */
class AddOAuthTokensRotationSeal extends CakeDCOAuthServerMigration
{
    /**
     * @return void
     */
    public function up(): void
    {
        $table = $this->table(PluginConfig::fromConfigure()->tablePrefix() . 'tokens');
        if (!$table->hasColumn('rotation_seal')) {
            $table->addColumn('rotation_seal', 'text', ['null' => true])->update();
        }
    }

    /**
     * @return void
     */
    public function down(): void
    {
        $table = $this->table(PluginConfig::fromConfigure()->tablePrefix() . 'tokens');
        if ($table->hasColumn('rotation_seal')) {
            $table->removeColumn('rotation_seal')->update();
        }
    }
}

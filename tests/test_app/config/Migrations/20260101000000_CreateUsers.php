<?php
declare(strict_types=1);

if (!class_exists('CakeDCOAuthServerMigration', false)) {
    class_alias(
        class_exists('Migrations\\AbstractMigration') ? 'Migrations\\AbstractMigration' : 'Migrations\\BaseMigration',
        'CakeDCOAuthServerMigration',
    );
}

class CreateUsers extends CakeDCOAuthServerMigration
{
    public function up(): void
    {
        // The fixture gives the ids, which PostgreSQL refuses for the GENERATED ALWAYS column migrations 3 makes.
        $this->table('users', ['id' => false, 'primary_key' => ['id']])
            ->addColumn('id', 'integer', ['identity' => true, 'generated' => 'BY DEFAULT'])
            ->addColumn('name', 'string', ['limit' => 100])
            ->addColumn('email', 'string', ['limit' => 100])
            ->addColumn('role', 'string', ['limit' => 20])
            ->addColumn('active', 'boolean', ['default' => true])
            ->create();
    }

    public function down(): void
    {
        $this->table('users')->drop()->save();
    }
}

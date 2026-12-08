<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Model\Table;

use Cake\Database\Schema\TableSchemaInterface;
use Cake\ORM\Table;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Database\Type\UtcDateTimeType;

/**
 * OAuth consents.
 */
class OauthConsentsTable extends Table
{
    /**
     * @param array<string, mixed> $config Configuration.
     * @return void
     */
    public function initialize(array $config): void
    {
        parent::initialize($config);
        $this->setTable(PluginConfig::fromConfigure()->tablePrefix() . 'consents');
        $this->setPrimaryKey('id');
    }

    /**
     * Maps the JSON text columns and pins the datetime columns to UTC.
     *
     * @return \Cake\Database\Schema\TableSchemaInterface
     */
    public function getSchema(): TableSchemaInterface
    {
        $schema = parent::getSchema()
            ->setColumnType('scopes', 'json');

        return UtcDateTimeType::apply($schema, [
            'created',
            'modified',
        ]);
    }
}

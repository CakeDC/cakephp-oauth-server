<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\Support;

/**
 * The names of the plugin's tables in this run. The suite runs with the default prefix, or with the one in the
 * environment variable OAUTH_TEST_TABLE_PREFIX, which the bootstrap writes to `OAuthServer.tablePrefix`.
 */
final class TableNames
{
    /**
     * @param string $name A table name without the prefix, such as `clients`.
     * @return string
     */
    public static function of(string $name): string
    {
        return (self::configuredPrefix() ?? 'oauth_') . $name;
    }

    /**
     * The prefix this run configures, or null for a run without the setting.
     *
     * @return string|null
     */
    public static function configuredPrefix(): ?string
    {
        $prefix = getenv('OAUTH_TEST_TABLE_PREFIX');

        return $prefix === false || $prefix === '' ? null : $prefix;
    }
}

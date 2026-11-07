<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Model\Entity;

use Cake\ORM\Entity;

/**
 * An OAuth token row. The core's storage contract decides what is written, and OrmStorage writes with explicit
 * `accessibleFields`, so no field is mass assignable: a form patched into it (an admin screen) changes nothing
 * unless the application lists the fields it means. The `token_hash` and the `rotation_seal` (encrypted token
 * values) are never serialized (toArray(), JSON).
 */
class OauthToken extends Entity
{
    /**
     * @var array<string, bool>
     */
    protected array $_accessible = ['*' => false];

    /**
     * @var list<string>
     */
    protected array $_hidden = ['token_hash', 'rotation_seal'];
}

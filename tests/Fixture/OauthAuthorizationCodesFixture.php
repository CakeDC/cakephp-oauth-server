<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\Fixture;

use Cake\TestSuite\Fixture\TestFixture;
use CakeDC\OAuthServer\Test\Support\TableNames;

class OauthAuthorizationCodesFixture extends TestFixture
{
    public array $records = [];

    public function init(): void
    {
        $this->table = TableNames::of('authorization_codes');
        parent::init();
    }
}

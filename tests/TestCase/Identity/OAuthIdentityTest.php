<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Identity;

use ArrayAccess;
use ArrayObject;
use Authentication\AuthenticationService;
use Authentication\Identity;
use Authorization\AuthorizationService;
use Authorization\IdentityDecorator;
use Authorization\Policy\MapResolver;
use Cake\Http\ServerRequest;
use Cake\ORM\Entity;
use Cake\TestSuite\TestCase;
use CakeDC\OAuth\Server\Owner\ResourceOwner;
use CakeDC\OAuth\Server\Owner\SubjectType;
use CakeDC\OAuth\Server\Resource\ProtectedResource;
use CakeDC\OAuth\Server\Token\Token;
use CakeDC\OAuth\Server\Token\TokenType;
use CakeDC\OAuth\Server\Token\ValidatedToken;
use CakeDC\OAuthServer\Identity\OAuthIdentity;
use CakeDC\OAuthServer\OAuthServer;
use DateTimeImmutable;

class OAuthIdentityTest extends TestCase
{
    private function validated(mixed $identity, string $hash = 'hash'): ValidatedToken
    {
        $token = new Token('id', $hash, TokenType::Access, 'f', null, '1', SubjectType::User, 'http://localhost/api', ['api'], new DateTimeImmutable());

        return new ValidatedToken(
            $token,
            new ResourceOwner('1', 'Ada', $identity),
            null,
            new ProtectedResource('http://localhost/api', 'API', ['api' => 'Use the API']),
            ['api'],
        );
    }

    public function testDelegatesToTheOwnersIdentity(): void
    {
        $entity = new Entity(['id' => 1, 'name' => 'Ada', 'role' => 'admin']);
        $identity = new OAuthIdentity($this->validated(new Identity($entity)));

        $this->assertSame(1, $identity->getIdentifier());
        $this->assertSame($entity, $identity->getOriginalData());
        $this->assertSame('admin', $identity['role']);
        $this->assertSame('Ada', $identity->name);
        $this->assertTrue(isset($identity['role']));
        $this->assertTrue($identity->hasScope('api'));
        $this->assertFalse($identity->hasScope('admin'));
    }

    public function testFallsBackToTheSubject(): void
    {
        $identity = new OAuthIdentity($this->validated(null));

        $this->assertSame('1', $identity->getIdentifier());
        $this->assertSame(['id' => '1'], $identity->getOriginalData());
    }

    /**
     * cakedc/auth on CakePHP 4 asks the identity for an array, as it asks the entity of a session login.
     *
     * @dataProvider ownersAsArray
     * @param mixed $owner What the user provider gave.
     * @param array<string, mixed> $expected The owner's data.
     */
    public function testToArrayIsTheOwnersOwnData(mixed $owner, array $expected): void
    {
        $identity = new OAuthIdentity($this->validated($owner, 'the-token-hash'));

        $this->assertSame($expected, $identity->toArray());
        // Neither the token, nor its hash, nor anything else about it.
        $json = (string)json_encode($identity->toArray());
        $this->assertStringNotContainsString('the-token-hash', $json);
        $this->assertStringNotContainsString('http://localhost/api', $json);
        $this->assertSame('{}', json_encode($identity));
    }

    /**
     * @return array<string, array{mixed, array<string, mixed>}>
     */
    public static function ownersAsArray(): array
    {
        $data = ['id' => 1, 'name' => 'Ada'];
        $entity = fn(): Entity => (new Entity($data + ['password' => 'a-password-hash']))->setHidden(['password']);

        return [
            'an entity, without its hidden fields' => [$entity(), $data],
            'an identity with an entity' => [new Identity($entity()), $data],
            'an identity with an array' => [new Identity($data), $data],
            'an array' => [$data, $data],
            'an ArrayObject' => [new ArrayObject($data), $data],
            'an identity with an ArrayObject' => [new Identity(new ArrayObject($data)), $data],
            'no data, only the subject' => [null, ['id' => '1']],
        ];
    }

    public function testToArrayOfDataThatCannotBeListedIsTheIdentifier(): void
    {
        $data = new class implements ArrayAccess {
            public function offsetExists(mixed $offset): bool
            {
                return $offset === 'id';
            }

            public function offsetGet(mixed $offset): mixed
            {
                return $offset === 'id' ? 7 : null;
            }

            public function offsetSet(mixed $offset, mixed $value): void
            {
            }

            public function offsetUnset(mixed $offset): void
            {
            }
        };

        $this->assertSame(['id' => 7], (new OAuthIdentity($this->validated(new Identity($data))))->toArray());
        $this->assertSame(['id' => '1'], (new OAuthIdentity($this->validated($data)))->toArray());
    }

    public function testTheTokenIsReadableFromTheRequest(): void
    {
        $validated = $this->validated(['id' => 1]);
        $oauth = new OAuthIdentity($validated);
        $decorated = new IdentityDecorator(new AuthorizationService(new MapResolver()), $oauth);

        $this->assertSame($validated, OAuthServer::token((new ServerRequest())->withAttribute('identity', $oauth)));
        $this->assertSame($validated, OAuthServer::token((new ServerRequest())->withAttribute('identity', $decorated)));
        $this->assertNull(OAuthServer::token((new ServerRequest())->withAttribute('identity', new Identity(['id' => 1]))));
        $this->assertNull(OAuthServer::token(
            (new ServerRequest())->withAttribute('identity', new IdentityDecorator(new AuthorizationService(new MapResolver()), new Identity(['id' => 1]))),
        ));
        $this->assertNull(OAuthServer::token(new ServerRequest()));
    }

    public function testFieldMapsOfTheOwnersIdentityApply(): void
    {
        $entity = new Entity(['id' => 1, 'full_name' => 'Ada']);
        $identity = new OAuthIdentity($this->validated(new Identity($entity, ['fieldMap' => ['name' => 'full_name']])));

        $this->assertSame('Ada', $identity->get('name'));
        $this->assertSame('Ada', $identity['name']);
        $this->assertSame('Ada', $identity->name);
        $this->assertNull($identity->get('missing'));
    }

    public function testTheTokenIsFoundUnderARenamedIdentityAttribute(): void
    {
        $validated = $this->validated(['id' => 1]);
        $service = new AuthenticationService(['identityAttribute' => 'principal']);
        $request = (new ServerRequest())
            ->withAttribute('authentication', $service)
            ->withAttribute('principal', new OAuthIdentity($validated));

        $this->assertSame($validated, OAuthServer::token($request));
        $this->assertNull(OAuthServer::token((new ServerRequest())->withAttribute('principal', new OAuthIdentity($validated))));
        $this->assertSame($validated, OAuthIdentity::fromRequest(
            (new ServerRequest())->withAttribute('principal', new OAuthIdentity($validated)),
            'principal',
        ));
    }
}

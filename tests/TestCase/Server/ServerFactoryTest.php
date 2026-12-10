<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Test\TestCase\Server;

use Cake\Http\ServerRequest;
use Cake\TestSuite\TestCase;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Identity\OrmUserProvider;
use CakeDC\OAuthServer\Identity\SessionUserContext;
use CakeDC\OAuthServer\Server\ServerFactory;
use CakeDC\OAuthServer\Test\Support\StubUserProvider;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use stdClass;

class ServerFactoryTest extends TestCase
{
    /**
     * @param mixed $className The userProvider className setting.
     * @return \CakeDC\OAuthServer\Server\ServerFactory
     */
    private function factory(mixed $className): ServerFactory
    {
        $settings = $className === null ? [] : ['className' => $className, 'table' => 'People'];

        return new ServerFactory(new PluginConfig(['userProvider' => $settings]));
    }

    /**
     * @return void
     */
    public function testTheDefaultProviderIsTheOrmOne(): void
    {
        $this->assertInstanceOf(OrmUserProvider::class, $this->factory(null)->userProvider());
    }

    /**
     * @return void
     */
    public function testAnInstanceIsUsedAsIs(): void
    {
        $instance = new StubUserProvider();

        $this->assertSame($instance, $this->factory($instance)->userProvider());
    }

    /**
     * @return void
     */
    public function testACustomClassIsBuiltWithTheSettings(): void
    {
        $provider = $this->factory(StubUserProvider::class)->userProvider();

        $this->assertInstanceOf(StubUserProvider::class, $provider);
        $this->assertSame('People', $provider->config['table']);
    }

    /**
     * @return void
     */
    public function testAnInvalidClassFailsClearly(): void
    {
        foreach ([stdClass::class, 'No\\Such\\Class', 42] as $invalid) {
            try {
                $this->factory($invalid)->userProvider();
                $this->fail('Expected an exception');
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('OAuthServer.userProvider.className', $e->getMessage());
            }
        }
    }

    /**
     * @return void
     */
    public function testTheUserContextSendsPeopleToTheConfiguredLogin(): void
    {
        $factory = new ServerFactory(new PluginConfig(['login' => ['url' => '/sign-in', 'redirectParam' => 'next']]));

        $context = $factory->userContext();

        $this->assertInstanceOf(SessionUserContext::class, $context);
        $this->assertSame(
            '/sign-in?next=%2Foauth%2Fadmin%2Fclients',
            $context->loginResponse(new ServerRequest(), '/oauth/admin/clients')->getHeaderLine('Location'),
        );
    }

    /**
     * @return void
     */
    public function testTheUserContextReloadsPeopleWithTheConfiguredProvider(): void
    {
        // The stub provider knows nobody, so even a signed in session has no owner.
        $request = (new ServerRequest())->withAttribute('identity', ['id' => 1]);

        $this->assertNull($this->factory(new StubUserProvider())->userContext()->currentOwner($request));
    }

    /**
     * @return void
     */
    public function testTheClientIpFallsBackToUnknown(): void
    {
        $this->assertSame('unknown', ServerFactory::clientIp(new ServerRequest()));
        $request = new ServerRequest(['environment' => ['REMOTE_ADDR' => '203.0.113.9']]);
        $this->assertSame('203.0.113.9', ServerFactory::clientIp($request));
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function forwardedFor(): array
    {
        return [
            'what the proxy adds is the last address' => ['198.51.100.7', '198.51.100.7'],
            'two proxies of the list' => ['198.51.100.7, 10.0.0.6', '198.51.100.7'],
            'an address the client made up comes before' => ['6.6.6.6, 198.51.100.7', '198.51.100.7'],
            'the client names a proxy of the list' => ['10.0.0.6, 6.6.6.6, 198.51.100.7', '198.51.100.7'],
            'the client names only a proxy of the list' => ['10.0.0.6, 198.51.100.7', '198.51.100.7'],
            'several of them' => ['10.0.0.5, 10.0.0.6, 6.6.6.6, 7.7.7.7, 198.51.100.7, 10.0.0.6', '198.51.100.7'],
            'a proxy asks on its own' => ['10.0.0.6', '10.0.0.5'],
            'empty parts' => ['198.51.100.7, , ', '198.51.100.7'],
        ];
    }

    #[DataProvider('forwardedFor')]
    public function testTheClientIpBehindProxiesIsTheLastAddressThatIsNotOneOfThem(string $header, string $expected): void
    {
        $request = new ServerRequest(['environment' => [
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_FOR' => $header,
        ]]);
        $request->setTrustedProxies(['10.0.0.5', '10.0.0.6']);

        $this->assertSame($expected, ServerFactory::clientIp($request));
    }

    public function testForwardedAddressesCountOnlyWhenProxiesAreTrusted(): void
    {
        $request = new ServerRequest(['environment' => [
            'REMOTE_ADDR' => '203.0.113.9',
            'HTTP_X_FORWARDED_FOR' => '6.6.6.6',
        ]]);

        $this->assertSame('203.0.113.9', ServerFactory::clientIp($request));
    }
}

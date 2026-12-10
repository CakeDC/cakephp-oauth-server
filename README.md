# CakeDC OAuth Server for CakePHP

An OAuth 2.1 authorization server for CakePHP 4 applications. It lets AI assistants (claude.ai, Claude
Code, other MCP clients) and your own programs get access tokens for your application's people. People
sign in with the login your application already has, approve what a client may do on a consent page, and
review or revoke their connections on a connections page.

The plugin is a thin CakePHP layer on top of [cakedc/oauth-server](https://github.com/CakeDC/oauth-server),
the framework independent core. The core does the OAuth work (endpoints, PKCE, refresh token rotation,
Client ID Metadata Documents, dynamic registration, rate limits). The plugin adds what a Cake application
needs: ORM storage and a migration, routes, an authenticator for `cakephp/authentication`, Cake views for
the pages, console commands, events on Cake's event manager and a test trait. The OAuth concepts, the
endpoint reference, the security model and the client setup guides live in the core's documentation, and
this documentation links to them instead of repeating them.

## Versions

This is the 1.x line, for CakePHP 4.

| Plugin | CakePHP | PHP | Branch |
| --- | --- | --- | --- |
| `1.x` | CakePHP 4.5.12+ / 4.6.5+ | PHP 8.2 and 8.3 | [1.next-cake4](https://github.com/CakeDC/cakephp-oauth-server/tree/1.next-cake4) |
| `2.x` | CakePHP 5.1.10+ | PHP 8.2+ | [2.next-cake5](https://github.com/CakeDC/cakephp-oauth-server/tree/2.next-cake5) |

1.0.0 and 1.0.1 were for CakePHP 5; their next release is 2.0.0. Require `^1.1` on CakePHP 4. Both lines have the
same features and settings, except the [one-time login links](docs/cakedc-users.md#one-time-login-links) of
`cakedc/auth`, which has none on CakePHP 4.

## Requirements

- PHP 8.2 or 8.3 (CakePHP 4 needs `laminas/laminas-diactoros` 2.x, which stops at PHP 8.3)
- CakePHP 4.5.12 or later in 4.5, or 4.6.5 or later
- `cakephp/authentication` 2.11.1 or later (your application needs a login that sets the `identity` request
  attribute)
- `cakephp/migrations` 3.9 or later
- Optional: `cakedc/users` 11 for a ready-made login (see [cakedc-users](docs/cakedc-users.md)), `cakedc/auth`
  for RBAC rules, `cakephp/authorization`

The floors are the oldest releases without known security advisories, which are also the oldest that current
Composer installs: CakePHP 4.5 before 4.5.12, CakePHP 4.6 before 4.6.5 and `cakephp/authentication` before 2.11.1
have published advisories, one of them an open redirect in the login return flow (`?redirect=`), the very flow the
consent page sends people through.

## Five minute start

1. Install the plugin. Composer installs the core with it.

   ```bash
   composer require cakedc/cakephp-oauth-server:^1.1
   ```

2. Load it in `src/Application.php`.

   ```php
   public function bootstrap(): void
   {
       parent::bootstrap();
       $this->addPlugin('CakeDC/OAuthServer');
   }
   ```

3. Create the tables.

   ```bash
   bin/cake migrations migrate -p CakeDC/OAuthServer
   ```

   They are called `oauth_clients`, `oauth_tokens` and so on. If your application has tables with those names, set
   [`tablePrefix`](docs/configuration.md#tableprefix) first.

4. Say who may use it: the plugin looks people up with the finder `active` of your users table, so that a
   deactivated person loses access at once. `cakedc/users` has it. Otherwise add it
   ([users](docs/users.md) explains it and the other settings).

   ```php
   // src/Model/Table/UsersTable.php
   use Cake\ORM\Query;

   public function findActive(Query $query, array $options): Query
   {
       return $query->where([$this->aliasField('active') => true]);
   }
   ```

5. Declare the resource you protect, in `config/app_local.php` (one resource is enough to start). The issuer
   defaults to `App.fullBaseUrl` and the secret is derived from `Security.salt`.

   ```php
   return [
       'OAuthServer' => [
           'resources' => [
               'https://example.com/mcp' => [
                   'name' => 'Example MCP',
                   'scopes' => [
                       'content:read' => 'Read your posts',
                       'content:write' => 'Edit drafts',
                   ],
                   'implies' => ['content:write' => ['content:read']],
                   'defaultScopes' => ['content:read'],
               ],
           ],
       ],
   ];
   ```

6. Let OAuth clients call the token endpoints, and API and MCP clients call your resources' routes, without a CSRF token (on those routes a request is skipped when it carries a bearer token of this server, or no credential at all; the CSRF cookie does not count, see [installation](docs/installation.md#csrf)). In `Application::middleware()`, after `RoutingMiddleware`, with the Token authenticator loaded before the session one:

   ```php
   use CakeDC\OAuthServer\OAuthServer;
   use Cake\Http\Middleware\CsrfProtectionMiddleware;
   use Psr\Http\Message\ServerRequestInterface;

   $csrf = new CsrfProtectionMiddleware();
   $csrf->skipCheckCallback(fn (ServerRequestInterface $request): bool => OAuthServer::csrfSkip($request));
   $middlewareQueue->add($csrf);
   ```

7. Check the setup.

   ```bash
   bin/cake oauth check
   ```

   No line may say `FAIL`. A `WARN` is a hint (for example, that the secret is derived from `Security.salt`).

8. Connect a client. The metadata document is at `https://example.com/.well-known/oauth-authorization-server`.
   To connect Claude, follow [clients](https://github.com/CakeDC/oauth-server/blob/1.x/docs/clients.md) in
   the core documentation. Protect your MCP endpoint or API as described in
   [protecting-apis](docs/protecting-apis.md) and [mcp](docs/mcp.md).

The consent page needs a person who is signed in. If your application has no login yet, read
[installation](docs/installation.md#authentication) first.

## Documentation

- [Contents](docs/index.md)
- [Installation](docs/installation.md): Composer, loading, migrations, CSRF, routes, authentication
- [Configuration](docs/configuration.md): every key, with defaults
- [Users](docs/users.md): who may sign in, who may authorize, service identities
- [cakedc/users](docs/cakedc-users.md): the plug and play integration
- [Protecting APIs](docs/protecting-apis.md): the token authenticator and scope checks
- [Admin pages](docs/admin.md): register, edit and revoke clients in the browser
- [Pages](docs/pages.md): consent and connections pages, layouts, templates, translations
- [Commands](docs/commands.md): the `oauth` console commands
- [Events](docs/events.md): the events and an audit log listener
- [Testing](docs/testing.md): `OAuthTestTrait`
- [MCP](docs/mcp.md): protecting a `cakedc/cakephp-mcp` server
- [Deployment](docs/deployment.md): https, proxies, subdirectories, nginx
- [Security](docs/security.md): what the plugin adds and a production checklist
- [Troubleshooting](docs/troubleshooting.md)

Not a CakePHP application? Use the core package [cakedc/oauth-server](https://github.com/CakeDC/oauth-server)
directly.

## License

MIT. See [LICENSE](LICENSE).

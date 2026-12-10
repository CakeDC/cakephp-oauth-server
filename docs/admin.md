# Admin pages

The plugin can serve a small set of pages where an administrator registers, edits and revokes OAuth clients, so
that nobody has to run `bin/cake oauth client add` on a server. They are off by default. An application that does
not turn them on gets no route, no template render and no change at all.

## Enabling

```php
// config/app_local.php
'OAuthServer' => [
    'admin' => [
        'enabled' => true,
        'canManage' => fn ($identity, \Cake\Http\ServerRequest $request): bool
            => $identity !== null && ($identity['role'] ?? null) === 'admin',
    ],
],
```

A closure in a configuration file works when the file is PHP, as `config/app_local.php` is. Put the callable
in `config/bootstrap.php` with `Configure::write()` if you prefer.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Connects the routes below `<routePrefix>/admin/clients` and lets the controller answer |
| `canManage` | callable | none | `callable(identity, request): bool`. Required when `enabled` is `true`: it says who may manage clients |
| `layout` | string, false or null | `null` | Layout of the pages: `null` is the plugin's `CakeDC/OAuthServer.oauth`, `false` renders each template alone, a string is your layout |

Unknown keys and values of the wrong type are configuration errors, like in the other sections. `bin/cake oauth
check` has an `Admin pages` line: it fails when `enabled` is `true` and `canManage` is missing.

With `enabled` off there is no admin route, and the controller answers 404 even when your application routes to it
some other way.

## Who may manage clients

Two checks protect the pages, and both have to pass.

1. **Your application's own access control** must let the administrators reach the controller `OAuthClients` of
   the plugin `CakeDC/OAuthServer`. `OAuthServer::rbacPermissions()` does not list it on purpose, and the
   controller never calls `skipAuthorization()`, so nothing opens it for you.
2. **`canManage`**, which runs on every request as a second line. Without a signed-in person the visitor goes to
   the login, as on the connections page. When `canManage` returns `false`, returns something that is not a bool
   or throws, the answer is 403. A throw or a non-bool result is also logged on the `oauth` scope, because it is a
   mistake to fix.

The `identity` argument is the `identity` of the `ResourceOwner` that the user provider builds for the signed-in
person: reloaded from the users table, as `userProvider.canAuthorize` receives it. With the plugin's
`OrmUserProvider` it is an `Authentication\Identity`, so `$identity['role']` works.

### With cakedc/users

`bin/cake users add_superuser` of cakedc/users 11 creates a user with the role `superuser` and `is_superuser` set to
true. Such a user already gets past the authorization of cakedc/users on every page: the `SuperuserPolicy` of
cakedc/auth lets anyone with `is_superuser` through, whatever the role and the rules. When your superusers are the
people who manage clients, a `canManage` that checks the same flag is all you add:

```php
'canManage' => fn ($identity, \Cake\Http\ServerRequest $request): bool
    => $identity !== null && (bool)($identity['is_superuser'] ?? false),
```

A rule for `OAuthClients` is essential when people who are not superusers manage clients. The default rules of
`vendor/cakedc/users/config/permissions.php` let the role `admin` reach every plugin and controller, so only people
with that role get in without one, and only while your `config/permissions.php` keeps that rule. Without a rule,
cakedc/auth refuses the pages before `canManage` runs, because the plugin does not open the controller for you
([cakedc-users](cakedc-users.md#using-rbac-to-decide-who-may-authorize) shows where the rules live).

Add the rule to the rules your application already has. Your `config/permissions.php` replaces the defaults of
cakedc/users as a whole, so a file that returns only this rule also locks everybody out of the login, the logout and
every other page. If you have no such file yet, copy `vendor/cakedc/users/config/permissions.php` to
`config/permissions.php` and add the rule at the top of its list, with the role of the people who manage clients
(`manager` in this example):

```php
// config/permissions.php, copied from vendor/cakedc/users/config/permissions.php
return [
    'CakeDC/Auth.permissions' => [
        // The client admin pages, for the role that manages them.
        [
            'role' => 'manager',
            'plugin' => 'CakeDC/OAuthServer',
            'controller' => 'OAuthClients',
            'action' => '*',
        ],
        // ... the rules of the copied file, unchanged
    ],
];
```

Then check the same role in `canManage`, so that both checks let in the same people:

```php
'canManage' => fn ($identity, \Cake\Http\ServerRequest $request): bool
    => $identity !== null && ($identity['role'] ?? null) === 'manager',
```

In the plug and play mode the plugin's `RbacPermissionsProvider` already puts `OAuthServer::rbacPermissions()` in
front of your file's rules. Only with a `permissions_provider_class` of your own do you wrap your rules in
`array_merge(OAuthServer::rbacPermissions(), [...])`, as in [cakedc-users](cakedc-users.md).

### With cakephp/authorization

The controller never skips the authorization check, so with `requireAuthorizationCheck` your application has to
authorize the request. A request policy does it. It needs `RequestAuthorizationMiddleware` after
`AuthorizationMiddleware`, and the policy registered for `ServerRequest::class` in the authorization service's
resolver.

Keep the resolver your application already has and put the request policy next to it in a `ResolverCollection`.
Returning a lone `MapResolver` instead would replace your resolver, and an application that uses `OrmResolver`
would lose the policies of its entities and tables:

```php
// src/Application.php
use App\Policy\RequestPolicy;
use Authorization\AuthorizationService;
use Authorization\Policy\MapResolver;
use Authorization\Policy\OrmResolver;
use Authorization\Policy\ResolverCollection;
use Cake\Http\ServerRequest;

// in getAuthorizationService():
return new AuthorizationService(new ResolverCollection([
    new MapResolver([ServerRequest::class => new RequestPolicy()]),
    // the resolver you already had
    new OrmResolver(),
]));
```

`RequestAuthorizationMiddleware` added to the whole queue asks the request policy about every route of your
application, so the policy has to answer for all of them. If you only want it for these pages, apply the middleware
to the `OAuthClients` controller alone, as the plugin's test application does:

```php
// src/Application.php, in middleware(), after AuthorizationMiddleware
use Authorization\Middleware\RequestAuthorizationMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

$middlewareQueue->add(function (ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface {
    $params = (array)$request->getAttribute('params');
    if (($params['plugin'] ?? null) === 'CakeDC/OAuthServer' && ($params['controller'] ?? null) === 'OAuthClients') {
        return (new RequestAuthorizationMiddleware())->process($request, $handler);
    }

    return $handler->handle($request);
});
```

With the middleware on the whole queue, add the condition for the `OAuthClients` controller to the request policy
your application already has, and leave the rest of it as it is. With the middleware on these pages only, that
condition is all the policy needs:

```php
// src/Policy/RequestPolicy.php
use Authorization\IdentityInterface;
use Authorization\Policy\RequestPolicyInterface;
use Authorization\Policy\ResultInterface;
use Cake\Http\ServerRequest;

class RequestPolicy implements RequestPolicyInterface
{
    public function canAccess(?IdentityInterface $identity, ServerRequest $request): bool|ResultInterface
    {
        if (
            $request->getParam('plugin') === 'CakeDC/OAuthServer'
            && $request->getParam('controller') === 'OAuthClients'
        ) {
            // Nobody signed in: let the controller send them to the login.
            return $identity === null || ($identity->getOriginalData()['role'] ?? null) === 'admin';
        }

        // ... the rules of your application for everything else
    }
}
```

A signed-out visitor has to pass here, because otherwise your unauthorized handler answers before the controller
can redirect to the login, as it does on the connections page. The controller then checks `canManage` for everyone
who is signed in, so this policy only needs to keep out people who are not administrators.

The plugin's other endpoints are unaffected: `OAuthController` still marks its own requests as authorized (see
[installation](installation.md#authorization)).

## CSRF

The pages need CakePHP's CSRF middleware (`CsrfProtectionMiddleware` or `SessionCsrfProtectionMiddleware`) on
their routes, as in [installation](installation.md#csrf). A change (any request other than GET or HEAD) that did
not go through it is refused with 403, and the refusal is logged on the `oauth` scope as a warning.
While the pages are enabled, `OAuthServer::csrfSkip()` never skips `<routePrefix>/admin/clients` or anything below
it, whatever your `tokenPaths` are. Your own routes elsewhere below `<routePrefix>/admin` are judged like any other
route, and so is every path there while the pages are off, as in 1.1.

## The pages

The routes are named, and their paths are below `<routePrefix>/admin/clients` (`/oauth/admin/clients` by default).
A client's pages take its internal id, a UUID, not its `client_id`; anything else is a 404.

| Route name | Path | What it is |
| --- | --- | --- |
| `oauth.admin.clients` | `/admin/clients` | The list |
| `oauth.admin.clients.add` | `/admin/clients/new` | New client |
| `oauth.admin.clients.credentials` | `/admin/clients/credentials` | The credentials, shown once |
| `oauth.admin.clients.view` | `/admin/clients/{id}` | One client |
| `oauth.admin.clients.edit` | `/admin/clients/{id}/edit` | Edit a manual client |
| `oauth.admin.clients.secret` | `/admin/clients/{id}/secret` | Regenerate the secret |
| `oauth.admin.clients.revoke` | `/admin/clients/{id}/revoke` | Revoke a client |
| `oauth.admin.clients.sessions` | `/admin/clients/{id}/sessions` | End all sessions of a metadata document client |

Link to them with `Router::url(['_name' => 'oauth.admin.clients'])`.

- **The list** searches by name (case-insensitive, a part of it) or by exact `client_id`, filters by origin
  (manual, self-registered or metadata document) and by status (active by default), shows 25 clients per page and
  puts the newest first.
- **New client** asks for a kind: a web application (confidential, gets a secret), a browser application (public),
  a mobile or desktop application (public and native: loopback http and private-use scheme redirect URIs), or a
  service (confidential, client credentials only, no redirect URIs; it also needs
  `OAuthServer.userProvider.forClient`, see [users](users.md#forclient)). It takes up to 10 redirect URIs, with an
  "Add another URI" button that works without JavaScript. Errors show next to the field or the URI. The rules are
  the ones of `ClientRegistrar::create()` in the core, the same as `oauth client add`.
- **The credentials page** follows a creation or a secret regeneration and shows the secret once (post, redirect,
  get). Until that page reads it, the secret lives only in the session key `OAuthServer.admin.credentials`, and only
  the administrator who asked can see it. A reload or another tab says it was already shown. A client revoked in
  between gets no secret. If a secret was lost (two creations in two tabs before the first credentials page was
  opened, or an error while rendering that page), regenerate it.
- **The client page** shows every field, the redirect URIs, scopes, grants, when it was created, last used and
  revoked, and how many people are connected (distinct people with a live token). When the client declared them, it
  also shows its home page and logo URL, as text only (no link, and no image fetched from a host the client chose),
  the stored metadata (the registration request or the metadata document, escaped), and when a metadata document
  was fetched and when it expires. The buttons depend on the client:

  | Client | Buttons |
  | --- | --- |
  | Manual, confidential | Edit, regenerate the secret, revoke |
  | Manual, public | Edit, revoke |
  | Self-registered | Revoke |
  | Metadata document | End all sessions |
  | Revoked | None |

- **Edit** changes the name, the redirect URIs, the scopes and the introspection permission. The kind and the
  grants never change. A client without the authorization code grant (a service) has no redirect URI inputs, and
  a save keeps the ones it has, as `oauth client edit` does. Stored scopes that are no longer configured are listed
  and removed on save. Self-registered, metadata document and revoked clients cannot be edited (404).

## What each action does

- **Regenerate the secret** asks for confirmation. The old secret stops working at once. Tokens already issued stay
  valid until they expire. Only manual confidential clients have one to regenerate.
- **Revoke** asks for confirmation and is permanent: every token of the client ends now.
- **End all sessions** is the only action of a metadata document client. A page that describes the client at a
  URL cannot be revoked here, because a revocation would lock that URL out of the whole server for every person,
  permanently. "End all sessions" revokes every token of the client and leaves the client usable, so the
  application can connect again. It dispatches `OAuthServer.tokenRevoked` with the reason `client_revoked`, the
  core's reason for "all the tokens of a client", even though the client stays active. To block such an
  application, use `cimd.allowedHosts` or `cimd.enabled`. A permanent revocation is still possible with `bin/cake
  oauth client revoke`.

Debug mode: CakePHP's development error page and DebugKit's panels can show or store request data, the session and
the view variables. Do not create a client or regenerate a secret on an application that runs in debug mode with
DebugKit, on a production server.

## Templates and their variables

The templates are in `templates/OAuthClients/` and are overridden like the other pages, from
`templates/plugin/CakeDC/OAuthServer/OAuthClients/` (see [pages](pages.md#overriding-a-template)). They render
with your `AppView`, so its helpers are available, and the forms must keep their CSRF field.

| Template | Variables |
| --- | --- |
| `index.php` | `$clients` (list of core `Client`), `$paging` (`page`, `pages`, `count`), `$filters` (`q`, `origin`, `status`) |
| `form.php` (new and edit) | `$formTitle`, `$formAction`, `$submitLabel`, `$chooseKind` (bool), `$values`, `$errors`, `$uriRows`, `$canAddUri`, `$scopeChoices` (scope to description), `$removedScopes`, `$clientName` (the name of the client being edited, or `null` on the new client form) |
| `credentials.php` | `$client` (or `null`), `$secret` (or `null`), `$regenerated` (bool: the secret was just regenerated, the client was just created otherwise), `$clientGone` (bool), `$endpoints` (`issuer`, `authorization`, `token`, `metadata`) |
| `view.php` | `$client`, `$connectedPeople`, `$canEdit`, `$canRegenerate`, `$canRevoke`, `$canEndSessions`, `$notice` (string or `null`) |
| `confirm.php` | `$client`, `$operation` (`secret`, `revoke` or `sessions`), `$connectedPeople` |

Print every value with `h()`. A client's name is chosen by whoever registered it; use `QuotedName::html` for it, as
in [pages](pages.md#variables). The pages use no JavaScript, and the plugin's layout has none either.

## Layout and headers

`OAuthServer.admin.layout` works like `consent.layout`. Every response the controller produces (the pages, its
redirects and its own 403, 404 and 503) carries `Cache-Control: no-store`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and the core's page `Content-Security-Policy`,
relaxed in the same way as on the connections page when you use your own layout. Responses that are produced before
the controller runs (the CSRF middleware's 403, your authorization's 403, the 404 for an id that is not a UUID) and
unexpected 500s come from your application and do not get these headers.

## Logs and events

Every change (create, edit, new secret, revoke, end sessions) writes one entry on the `oauth` log scope with the
administrator and the `client_id` (and the number of tokens for a revoke and for end sessions). A secret is never
logged.

The changes dispatch Cake events, listed in [events](events.md): `OAuthServer.clientRegistered`,
`OAuthServer.clientUpdated`, `OAuthServer.clientSecretRegenerated` (it never carries the secret) and
`OAuthServer.clientRevoked`, plus `OAuthServer.tokenRevoked` for the tokens ended.

## Commands

The same operations exist on the command line: `oauth client add`, `oauth client edit`, `oauth client secret` and
`oauth client revoke`. See [commands](commands.md).

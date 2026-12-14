# Protecting APIs

To accept the tokens this server issues on your own routes (a JSON API, an MCP endpoint), load the
plugin's authenticator into your `cakephp/authentication` service. It reads `Authorization: Bearer ...`,
validates the token with the core's `TokenValidator` and, when it is good, produces an identity that
behaves like the person's own identity and also carries the token.

The core page [protecting resources](https://github.com/CakeDC/oauth-server/blob/1.x/docs/protecting-resources.md)
explains the token model (scopes are computed when the token is used, personal tokens, revocation).

## Loading the authenticator

```php
// src/Application.php
public function getAuthenticationService(ServerRequestInterface $request): AuthenticationServiceInterface
{
    // With `prefix` and `plugin`: without them Router::url() uses those of the current request.
    $login = ['prefix' => false, 'plugin' => null, 'controller' => 'Users', 'action' => 'login'];
    $service = new AuthenticationService([
        'unauthenticatedRedirect' => Router::url($login),
        'queryParam' => 'redirect',
    ]);

    $service->loadAuthenticator('CakeDC/OAuthServer.Token', [
        'resource' => 'https://example.com/api',
        'resourceMetadataUrl' => 'https://example.com/.well-known/oauth-protected-resource',
    ]);
    $service->loadAuthenticator('Authentication.Session');
    $service->loadAuthenticator('Authentication.Form', [
        'fields' => ['username' => 'email', 'password' => 'password'],
        'loginUrl' => $login,
    ]);

    return $service;
}
```

With `cakephp/authentication` 3.3, write `'loginUrl' => Router::url($login)`: it compares a string and does not
understand the array. Version 4 wants the array: a string of `Router::url()` already has the base path, which 4 adds
again, so in an application in a subdirectory the login would never match.

Options of `CakeDC\OAuthServer\Authenticator\TokenAuthenticator`:

| Option | Default | Meaning |
| --- | --- | --- |
| `resource` | `null` | The resource identifier the token must be issued for, or a list of them. `null` is the server's default resource. Each must be declared in `OAuthServer.resources` (in any spelling); otherwise every token of this server is refused with 401. With a list, a request is checked against the resources whose token paths cover it, the token's own resource first |
| `resourceMetadataUrl` | `null` | URL of the protected resource metadata document (RFC 9728) that your endpoint serves. When set, it is added to the 401 challenge as `resource_metadata` |
| `skipTwoFactorVerify` | `true` | For `cakedc/users`: a token is not asked for a second factor |

With `CakeDC/Users` loaded, the plugin registers the authenticator itself under the name
`OAuthServerToken`; see [cakedc-users](cakedc-users.md).

Where the authenticator accepts a resource's tokens comes from `OAuthServer.tokenPaths`
([configuration](configuration.md#tokenpaths)), by default the path of the resource identifier. It is one
setting for the authenticators and for `OAuthServer::csrfSkip()`, so they always agree. Bearer tokens are read
from the `Authorization` header only (RFC 6750). An authenticator that still sets the `paths` or `header` option
of 1.0.0-beta1 refuses every token of this server, with a message that names the replacement.

Building the authenticator reads no configuration, so a wrong option or a broken `OAuthServer` configuration
cannot break the pages of your application, the login included. The resources, the paths and the server are
resolved on the first request that carries a bearer token with this server's prefix. When that fails (an
undeclared `resource`, a root resource without token paths, an invalid `OAuthServer.tokenPaths`, a removed
option, a configuration the server cannot be built from) the request gets the 401 challenge with `The access token cannot be validated.`, it is
never handed to the next authenticator, and the reason goes to the `oauth` log. `bin/cake oauth check` reports
the same problem on its `Authenticators` line; run it after every change.

## Authenticator order

Load `CakeDC/OAuthServer.Token` before the session, cookie (remember-me) and form authenticators. The first
authenticator that succeeds wins: if the session came first, a request that carries a session cookie and a
revoked or made up bearer token would run as the session user and the token would never be checked. With the
token first, a request with a bearer token of this server is the token's request: a token that does not
validate gets the 401 challenge and the session is never consulted, and a request with a bearer token on
`/oauth/authorize` is not a browser login (being outside the token's path it is refused with 401).

This order is also what makes the CSRF rule safe: `OAuthServer::csrfSkip()` skips CSRF for any request with a
bearer token of this server's prefix on the token paths, without looking the token up
([CSRF on token routes](#csrf-on-token-routes)). `bin/cake oauth check` fails when a session, cookie or form
authenticator comes before the Token authenticator.

## Where a token works

A token is for one resource, and that resource lives at its URL (RFC 8707). The authenticator therefore
authenticates only on the routes of that resource, which it tells by two checks against its token paths
(`OAuthServer.tokenPaths`, by default the path of the `resource`), matched on segment boundaries (`/api` covers
`/api` and `/api/x`, not `/apix`), base directory included, after the router's normalisation (a path with `%2F`,
`//` or `.` / `..` segments matches nothing):

- the request path, base directory included, is within the paths;
- the route that matched the request is within them too: the static part of its template (everything
  before the first `{placeholder}` or `*`, with the base directory in front) must be within the paths.
  The router, not the URL, decides which action runs, so this is the check that matters for your session
  pages.

A request that carries one of this server's tokens and fails either check is challenged with 401
(`error="invalid_token"`, "The access token is not valid at this address") and never authenticated, even
when it also carries a session cookie. Requests without one of this server's tokens, or with a foreign one,
pass on to your other authenticators as before.

So a token for `https://example.com/api` can act as the person on a route whose template starts with
`/api`, and on no other route. Some consequences:

- A route whose template starts with a placeholder (`/{tenant}/account/delete`, `/{lang}/...`, a `/{slug}`
  catch-all, the fallbacks `/{controller}/{action}/*`) is never on the routes of `/api`, even for the URL
  `/api/account/delete`. Give the routes of a resource a static prefix within its paths (`/api/{tenant}/...`,
  not `/{tenant}/api/...`), or the token is refused on them. A static part that ends inside a segment
  (`/api-{version}`) counts only up to the last complete segment.
- Everything you connect below the resource's path is part of the resource: a session page at
  `/api/account/delete` accepts the token. Keep session pages out of your resources' paths.
- Token paths set to `['/']` accept the token on every route of the application, session pages included.
  Only the consent and connections pages still refuse it as a login.
- Load `RoutingMiddleware` before `AuthenticationMiddleware`, as the CakePHP application skeleton does.
  Before routing there is no matched route, and every one of this server's tokens is refused with 401.

Inside its routes the token proves who the caller is and which scopes were granted, nothing more: your
actions still check `OAuthServer::token($request)->hasScope(...)`. `OAuthServer::csrfSkip()` decides where a
request is on the routes of a resource by the same two checks and the same setting (see
[installation](installation.md#csrf)).

Use one Token authenticator per authentication service; give it a list of resources when it protects several.
A token carrying this server's prefix but issued for a resource that does not cover the route is challenged with
401.

The server's own endpoints (the metadata document, `token`, `register`, `revoke` and `introspect`) are left to
the server: the authenticator does not challenge a bearer token there, so a client whose HTTP layer adds its
token to every request gets the answer the RFCs define. The consent and connections pages are session pages and
stay outside every token's paths.

## Why it only challenges its own tokens

`cakephp/authentication` asks every stateless authenticator for its challenge when authentication fails,
before it tries the next one. So that it cannot block other schemes, this authenticator answers 401 only
for a request that carries a bearer token with this server's prefix (`<tokenPrefix>_at_...` or
`<tokenPrefix>_pat_...`). A refresh token of this server (`<tokenPrefix>_rt_...`) sent as a bearer token is
refused with 401 too (`A refresh token is not an access token.`), without being looked up. A request with no `Authorization` header, with another scheme (Basic, a JWT) or with
a token of another system passes on to the next authenticator.

That means anonymous requests are not challenged by this authenticator. If you want a 401 for requests with
no credentials on your API routes, use `cakephp/authentication`'s own handling for that: the
`AuthenticationComponent` throws `UnauthenticatedException` for a missing identity while its
`requireIdentity` option is `true` (the default), or you check `getIdentity()` yourself.

## The 401 response

For an invalid, expired, revoked or foreign own-prefix token the authenticator throws
`AuthenticationRequiredException`, which Cake turns into this response:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource", error="invalid_token", error_description="The access token is invalid."
Content-Type: application/json
Cache-Control: no-store
Pragma: no-cache

{"error":"invalid_token","error_description":"The access token is invalid."}
```

`resource_metadata` appears only when `resourceMetadataUrl` is set. The description comes from the core's
`ValidationFailure`.

## CSRF on token routes

A POST, PUT or DELETE from an API client to your API route would be rejected by Cake's CSRF middleware,
because API clients send no CSRF token. On the routes of your resources, `OAuthServer::csrfSkip()` (see
[installation](installation.md#csrf)) returns `true` for a request with a bearer token of this server's prefix,
whatever cookies it carries (a client with a cookie jar sends back the CSRF cookie, a load balancer adds its
own), and for a request without any credential (no `Authorization` header, no cookie but the CSRF cookie), so
using it in `skipCheckCallback()` is enough. A client whose token expired, was revoked or belongs to another
resource therefore gets the 401 above with its challenge, and knows to refresh or to sign in again; a client
that sends no token reaches your action. Keep CSRF protection on for your session routes and never disable it
globally: a request without a token of this server that carries a session or other cookie is still checked,
and gets 403 before the authenticator sees it. Load the Token authenticator first
([authenticator order](#authenticator-order)): a browser cannot be made to send a bearer token by another
site, so a bearer request is no CSRF, but only with the Token authenticator first is a session cookie sent along
with a made up token never used.

## Reading the token and checking scopes

`OAuthServer::token($request)` returns the `ValidatedToken` of a request authenticated by the Token
authenticator, or `null`. It also works when `cakephp/authorization` has wrapped the identity in its
`IdentityDecorator`.

```php
// src/Controller/Api/PostsController.php
use Cake\Http\Exception\ForbiddenException;
use CakeDC\OAuthServer\OAuthServer;

public function publish(string $id): Response
{
    $token = OAuthServer::token($this->request);
    if ($token !== null && !$token->hasScope('content:publish')) {
        $error = new ForbiddenException('The token needs the content:publish scope.');
        $error->setHeaders([
            'WWW-Authenticate' => 'Bearer error="insufficient_scope", scope="content:publish"',
        ]);

        throw $error;
    }

    // ... publish the post
}
```

A `ValidatedToken` has `owner` (the person, with `subject` and `identity`), `client`, `resource`,
`scopes` and `hasScope()`. Scopes are computed at the moment of the check, so a scope removed from the
configuration or from the person's allowance disappears from live tokens at once.

The identity of an authenticated request is an `OAuthIdentity`. It behaves like the person's own identity
(`$identity['email']`, `getIdentifier()`) and adds the token:

```php
use CakeDC\OAuthServer\Identity\OAuthIdentity;

$identity = $this->Authentication->getIdentity();
if ($identity instanceof OAuthIdentity && $identity->hasScope('content:read')) {
    $token = $identity->getOAuthToken();
}
```

When `$this->Authentication->getIdentity()` returns an `IdentityDecorator` (with `cakephp/authorization`),
use `OAuthServer::token($this->request)`; it unwraps it for you.

A person who signed in with the browser session has no token. Decide for your routes whether session
requests may pass: `OAuthServer::token($request) === null` means "not a token request".

## In policies

Policies get the identity, not the request. Check scopes in the controller (as above) or in a middleware,
and keep policies about the person.

## Without a login for APIs

If a route is for tokens only, you can skip the session authenticators for it by building the service per
request:

```php
public function getAuthenticationService(ServerRequestInterface $request): AuthenticationServiceInterface
{
    $service = new AuthenticationService();
    $service->loadAuthenticator('CakeDC/OAuthServer.Token', ['resource' => 'https://example.com/api']);
    if (!str_starts_with($request->getUri()->getPath(), '/api/')) {
        $service->loadAuthenticator('Authentication.Session');
    }

    return $service;
}
```

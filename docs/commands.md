# Commands

The plugin registers eight commands, all run with `bin/cake` (inside DDEV: `ddev exec bin/cake ...`). The
commands use the same configuration and storage as the web endpoints.

| Command | Purpose |
| --- | --- |
| `oauth client add` | Register a client by hand |
| `oauth client list` | List the clients |
| `oauth client edit` | Change the name, redirect URIs, scopes or introspection of a client |
| `oauth client secret` | Give a client a new secret |
| `oauth client revoke` | Revoke a client and its tokens |
| `oauth token revoke` | Revoke the tokens of a person or a client |
| `oauth prune` | Delete expired data |
| `oauth check` | Check the setup |

## oauth client add

```bash
bin/cake oauth client add NAME [--redirect-uri URI]... [--confidential] [--grant GRANT]...
    [--scope SCOPE]... [--introspection] [--native]
```

Registers a client (type `Registered`). `NAME` is the display name: up to 255 characters, with at least one
letter, number, punctuation or symbol, and without control characters, bidirectional controls or other
invisible characters (the core's name rules; joiners inside Persian or Indic words and emoji sequences are
fine). A name that breaks them prints the core's error and exits with a non-zero code. Private-use redirect URIs
(`com.example.app:/oauth/callback`) are accepted here whatever `registration.allowPrivateSchemes` says.

| Option | Meaning |
| --- | --- |
| `--redirect-uri` | A redirect URI. Repeat for more |
| `--confidential` | Give the client a secret (HTTP Basic authentication at the token endpoint) |
| `--grant` | `authorization_code`, `refresh_token` or `client_credentials`. Repeat for more. Default: the first two |
| `--scope` | A scope the client may ever get. Repeat for more. Default: any scope the resources declare |
| `--introspection` | Allow the client to call `/introspect`. Confidential clients only; a trusted resource server privilege |
| `--native` | The client is a native application (loopback or private-scheme redirect URIs) |

Examples:

```bash
# A web application with a secret
bin/cake oauth client add "Reporting dashboard" --confidential \
    --redirect-uri https://dashboard.example.com/oauth/callback

# A service acting for itself (also needs userProvider.forClient, see users.md)
bin/cake oauth client add "Nightly import" --confidential --grant client_credentials --scope content:read
```

Output:

```
client_id: 0b6f0a3c...
client_secret: (the secret, shown once)
Store the secret now; it is not shown again.
```

The last line is a warning and goes to standard error, so `bin/cake oauth client add ... > client.txt` keeps only
the id and the secret in the file.

The secret appears only for confidential clients, once. A refused input (for example a public client with
client credentials) prints the error and exits with a non-zero code. The service identity for the client
credentials grant is described in [users](users.md#forclient).

## oauth client list

```bash
bin/cake oauth client list
```

Prints a table of every client: client id, name, hosts, type, authentication method, created, last used and
revoked (`-` when empty). The name is what the client declared (a self-registered client chooses it, so the
column is headed "Name (declared)"); the hosts are the web hosts of its redirect URIs, plus "An application on
this computer" when one of them is a private-use scheme. Clients created from metadata documents (`MetadataDocument`) and by dynamic
registration (`Dynamic`) are listed next to the ones you added.

```
Client id   Name (declared)       Hosts                Type         Authentication       Created           Last used         Revoked
0b6f0a3c... Reporting dashboard   reports.example.com  registered   client_secret_basic  2026-10-16 12:00  2026-10-16 12:30  -
```

(The real output is drawn as a table with borders.)

## oauth client edit

```bash
bin/cake oauth client edit CLIENT_ID [--name NAME] [--redirect-uri URI]... [--add-redirect-uri URI]...
    [--remove-redirect-uri URI]... [--scope SCOPE]... [--any-scope] [--introspection | --no-introspection]
```

Changes a client registered by hand. What you do not pass keeps its stored value. The kind and the grants never
change.

| Option | Meaning |
| --- | --- |
| `--name` | The new display name, with the same rules as in `oauth client add` |
| `--redirect-uri` | Replaces the redirect URIs with these. Repeat for more |
| `--add-redirect-uri` | Adds a redirect URI when it is not there. Repeat for more |
| `--remove-redirect-uri` | Removes a redirect URI. One that is not there is an error and nothing changes. Repeat for more |
| `--scope` | Replaces the scopes the client may get. Repeat for more |
| `--any-scope` | The client may get any scope the resources declare. Not with `--scope` |
| `--introspection` / `--no-introspection` | Allow or stop allowing `/introspect`. Not both. Confidential clients only |

The changes apply in this order: the name, the replacement of the URIs, the additions, the removals. On success it
prints the client as it is now:

```
client_id: 0b6f0a3c...
name: Reporting dashboard
redirect_uris: https://dashboard.example.com/oauth/callback
scopes: (any)
introspection: no
```

For a client that exists, without any option it prints `Nothing changed: pass at least one option to edit the
client.` and exits with code 0. An unknown id (with or without options), a client that cannot be edited
(self-registered, metadata document or revoked), a combination of options that contradict each other or a value
the core refuses (the message names the redirect URI) prints the error, exits with a non-zero code and changes
nothing.

A client without the authorization code grant, such as a service with client credentials only, has no use for
redirect URIs. `--redirect-uri`, `--add-redirect-uri` and `--remove-redirect-uri` are refused for it, and the URIs
it already has stay as they are. The [admin pages](admin.md) do the same: their edit form has no URI inputs for
such a client, and a save keeps the stored ones.

A scope the client has stored but that is no longer configured is handled differently here and on the admin pages.
The edit form lists it and removes it on save. This command sends the stored scopes back to the core, which refuses
them, so every edit of that client fails with `The scope "X" does not exist.`, even one that only passes `--name`,
until you also pass `--scope` with the scopes to keep, or `--any-scope`.

## oauth client secret

```bash
bin/cake oauth client secret CLIENT_ID
```

Gives a confidential client registered by hand a new secret. The old one stops working at once, and the tokens
already issued stay valid. The new secret is printed once:

```
client_id: 0b6f0a3c...
client_secret: (the new secret, shown once)
Store it now: it is not shown again.
```

The last line is a warning and goes to standard error, as in `oauth client add`. A public client, a client that was
not registered by hand, a revoked one and an unknown id print an error and exit with a non-zero code.

## oauth client revoke

```bash
bin/cake oauth client revoke CLIENT_ID
```

Marks the client revoked, forever, and revokes every token it holds. It goes through the core's client registrar,
as the [admin pages](admin.md) do, and dispatches `OAuthServer.clientRevoked`:

```
Revoked the client and 3 token(s).
```

An unknown id prints `No client with that id.` and exits with a non-zero code. This is also the only way to revoke
a client that comes from a metadata document: the admin pages only end its sessions.

## oauth token revoke

```bash
bin/cake oauth token revoke --subject ID [--consents]
bin/cake oauth token revoke --client CLIENT_ID
```

| Option | Meaning |
| --- | --- |
| `--subject` | The person's id (the primary key of the users table). Revokes their access, refresh and personal tokens, and deletes the authorization codes they have not exchanged yet |
| `--consents` | With `--subject`: also delete the person's remembered consents, so no client they approved before can skip the consent page |
| `--client` | The client id. Revokes every token of that client and deletes its codes not exchanged yet (the client itself stays valid; use `oauth client revoke` to end it) |

Pending codes are deleted before the tokens are revoked, so a code issued a moment before cannot open a new
connection afterwards; an exchange already in flight either fails or has its tokens revoked. Exchanged codes are
kept, so a replayed code still revokes what it issued.

```
Revoked 4 token(s).
Deleted 2 consent(s).
```

The `Deleted ... consent(s)` line appears with `--consents`. Pass either `--subject` (optionally with
`--consents`) or `--client`; any other combination prints
`Pass either --subject (optionally with --consents) or --client.` and fails.

To cut a person off completely, use `--subject ID --consents`.

## oauth prune

```bash
bin/cake oauth prune
```

Deletes what is no longer needed: expired authorization codes, expired and revoked tokens (kept for
`retentionDays` first) and clients nobody needs any more. Revoked clients stay as records, because revocation
is permanent. It prints:

```
Deleted 12 codes, 340 tokens and 1 clients.
```

Run it daily:

```
# crontab -e (as the user that runs the application)
17 3 * * * cd /var/www/app && bin/cake oauth prune >> logs/oauth_prune.log 2>&1
```

Pruning does not weaken the family lifetime cap: it is stored with every token (`family_started_at`).
Pruning is safe while the application serves requests: each unused client is claimed with one conditional
`UPDATE` inside its own transaction (after locking its row on MySQL, MariaDB and PostgreSQL) and deleted only
when the claim succeeds, so a client that a request used, or gave a new token, after `oauth prune` picked it is
kept with its token.
More in the core's [operations](https://github.com/CakeDC/oauth-server/blob/1.x/docs/operations.md).

## oauth check

```bash
bin/cake oauth check
```

Runs the checks below and prints one line each, `[PASS]`, `[WARN]` or `[FAIL]`. The exit code is non-zero
when any check fails, so it is suitable for a deployment pipeline.

```
[WARN] Secret: derived from Security.salt; set OAuthServer.secret to rotate it without changing the salt
[PASS] Configuration: 1 resource(s), endpoints under https://example.com/oauth
[PASS] Issuer: https://example.com
[PASS] Tables: all four tables exist
[PASS] Users: Users with finder "active"
[PASS] Users integration: cakedc/users is not loaded
[PASS] Login URL: /users/login
[PASS] Routes: /oauth/token reaches the plugin
[PASS] Admin pages: disabled
[PASS] Middleware: RoutingMiddleware runs before the CSRF and authentication middleware
[PASS] CSRF: the token, register, revoke and introspect endpoints are skipped
[PASS] Authenticators: Token comes before Session, Form
[PASS] RBAC: cakedc/users is not loaded
[PASS] Rate limiting: cache "default"
[PASS] Client metadata documents: enabled
[PASS] Logging: the "oauth" log engine is configured
```

| Check | Fails or warns when |
| --- | --- |
| Secret | `OAuthServer.secret` is shorter than 32 characters (fail), or is not set and `Security.salt` is missing or short (fail); a derived secret only warns |
| Configuration | Builds the server the way the endpoints do (no request, no I/O) and fails when that is refused: an unknown key or a bad type in any section (the plugin's `users`, `consent`, `tokenPaths` and so on included, and a setting 1.0.0 removed, such as `services` or `users.paths`, with its replacement), an undeclared resource, a `tokenPrefix` that is not 1 to 16 lowercase letters or digits, a missing rate limit cache. Whatever fails here makes the endpoints answer 503 |
| Issuer | The issuer is invalid (fail). Warns for plain http, for an issuer with a path (the RFC 8414 document must be served at the host root), and when the issuer path differs from a configured `App.base`. When `App.base` is `false` (Cake detects the directory per request) the CLI cannot compare them and says so instead of guessing |
| Tables | Inspects the connection of the plugin's tables (not necessarily `default`; the message names it), for the names that `OAuthServer.tablePrefix` gives. Fails when the prefix is invalid, a table is missing (also when the prefix was changed after migrating), a column of the current migrations is missing (such as `oauth_tokens.rotation_seal`, added by `20261107120000_AddOAuthTokensRotationSeal.php`) or a unique key is missing (`client_id_hash`, `code_hash`, `token_hash`, and subject, client and resource of a consent): migrate, see [installation](installation.md#migrations). On MySQL and MariaDB it also fails when a column is not `utf8mb4_bin`. Warns when the index on `oauth_authorization_codes (subject)` is missing (run `bin/cake migrations migrate -p CakeDC/OAuthServer`, or copy `20261017120000_AddOAuthCodesSubjectIndex.php` among your application's migrations): revoking a person or a connection then scans every code. Each message names both ways to migrate |
| Users | The users table has no configured finder. A custom provider is reported as `custom user provider` |
| Users integration | Only with `CakeDC/Users`: `OAuthServer.users` is invalid, or the integration's resource is at the host root without paths in `OAuthServer.tokenPaths` (fail: the authenticator refuses every token); otherwise prints what the integration's Token authenticator validates and where. Warns when the one-time login authenticator (`Auth.Authenticators.OneTimeToken`) is not the plugin's guarded one, so it would read the `token` sent to the revoke and introspect endpoints ([cakedc-users](cakedc-users.md#one-time-login-links)) |
| Login URL | Prints the resolved login URL; fails when it cannot be built. Warns when a local string URL matches no route or controller (another site's URL is not checked) |
| Routes | `<prefix>/token` does not reach the plugin's controller: no route, or a route of your application connected before the plugin's takes it (fail) |
| Admin pages | `OAuthServer.admin.enabled` is `true` without `OAuthServer.admin.canManage` (fail: nobody could use the pages). Prints `disabled`, or the path the pages are under |
| Middleware | Your middleware queue, plus what your plugins add, has `CsrfProtectionMiddleware` (or the session one) or `AuthenticationMiddleware` before `RoutingMiddleware`: there is no matched route yet, so no request on a resource's routes is skipped by `csrfSkip()` and the Token authenticator refuses every token. Fails when a Token authenticator of this plugin is loaded (its tokens cannot work, or every POST with one gets 403), warns otherwise. Also warns when there is no `RoutingMiddleware` |
| CSRF | The `CsrfProtectionMiddleware` or `SessionCsrfProtectionMiddleware` of your application does not skip the token endpoint (fail), or also skips a session route: it probes `<prefix>/authorize`, `<prefix>/connections`, `/` and your login (fail; a callback like `fn () => true`). Warns when there is no CSRF middleware in the queue (the consent and connections pages rely on it) or when it cannot inspect the middleware |
| Authenticators | Builds your authentication service with probe requests at your bearer paths. Fails when a session, cookie (remember-me) or form authenticator comes before the Token authenticator: `OAuthServer::csrfSkip()` skips CSRF for a request with a bearer token of this server without looking it up, and only the Token authenticator first keeps a session cookie sent with a made up token from being used. Also fails when the service cannot be built, or when a Token authenticator would refuse every token: an undeclared `resource`, a resource at the host root without token paths, an invalid `OAuthServer.tokenPaths`, or the `paths` or `header` option that 1.0.0 removed. Warns when there is no Token authenticator (ignore that when your resources live in another application). With cakedc/users it reads `Auth.Authenticators` |
| RBAC | Only with `CakeDC/Users`: RBAC denies the OAuth endpoints (fail). See [cakedc-users](cakedc-users.md#what-oauth-check-says) |
| Rate limiting | `rateLimit.cache` is `null` (warn: the token endpoints are not throttled), the named cache configuration does not exist (fail), or it uses the `Array` or `Null` engine, which keeps nothing from one request to the next (warn: nothing is throttled) |
| Client metadata documents | Metadata documents are enabled but `ext-curl` is missing (fail), or `rateLimit.cache` is `null` or an `Array` or `Null` engine, so there is no fetch budget and no negative cache (warn) |
| Logging | No log engine receives the `oauth` scope (warn) |

No configuration breaks `bin/cake`: with an invalid one the routes are still connected (see
[configuration](configuration.md#an-invalid-configuration)), commands and migrations run, and `oauth check`
reports the problem on its `Configuration` line (or the line of the check that hit it). The web behaves the same
way: the application keeps working and only the OAuth endpoints answer 503. So a test of your application does
not fail on a bad `OAuthServer` setting unless it calls an OAuth endpoint; run `oauth check` in your pipeline.

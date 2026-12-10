<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Controller;

use Cake\Controller\Controller;
use Cake\Core\Configure;
use Cake\Database\Expression\QueryExpression;
use Cake\Event\EventInterface;
use Cake\Http\Exception\ForbiddenException;
use Cake\Http\Exception\HttpException;
use Cake\Http\Exception\NotFoundException;
use Cake\Http\Response;
use Cake\ORM\Locator\LocatorAwareTrait;
use Cake\ORM\Table;
use CakeDC\OAuth\Server\AuthorizationServer;
use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Client\GrantType;
use CakeDC\OAuth\Server\Exception\ClientNotEditableException;
use CakeDC\OAuth\Server\Exception\InvalidClientException;
use CakeDC\OAuth\Server\Http\HttpResponder;
use CakeDC\OAuth\Server\Owner\ResourceOwner;
use CakeDC\OAuth\Server\Owner\SubjectType;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Log\CakeLogger;
use CakeDC\OAuthServer\Server\ServerFactory;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\View\PageCsp;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\StreamFactory;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use SensitiveParameter;
use Throwable;

/**
 * The client admin pages: list, create, view, edit, re-key and revoke OAuth clients.
 *
 * `OAuthServer.admin.enabled` connects their routes; they have none otherwise. The application's own authorization
 * (RBAC rules, a policy) has to let its administrators reach them: `OAuthServer::rbacPermissions()` does not list this
 * controller, and it never skips a `cakephp/authorization` check. Then, before every action and for every method, the
 * person signed in with the application's browser login must be one `OAuthServer.admin.canManage` accepts: nobody
 * signed in goes to the login page, anybody else gets 403. A change (any method but GET and HEAD) must also have gone
 * through CakePHP's CSRF middleware, or it gets 403 too. Every answer, the error pages included, carries the core's
 * page headers: no caching, no framing, no referrer, no sniffing, no scripts.
 *
 * The controller extends Cake's base controller, never the host's, like OAuthController.
 *
 * @internal The plugin's routes reach it; not part of the public API. Change the pages through their templates,
 *   layout and translations, and who may use them through `OAuthServer.admin`.
 */
class OAuthClientsController extends Controller
{
    use LocatorAwareTrait;
    use ServerUnavailableTrait;

    /**
     * The headers of the core's pages that every admin answer carries.
     */
    private const PAGE_HEADERS = [
        'Cache-Control',
        'X-Frame-Options',
        'Referrer-Policy',
        'X-Content-Type-Options',
        'Content-Security-Policy',
    ];

    /**
     * The plugin's layout, used when `OAuthServer.admin.layout` is null.
     */
    private const PLUGIN_LAYOUT = 'CakeDC/OAuthServer.oauth';

    private const PAGE_SIZE = 25;

    /**
     * The longest search the list takes: the longest client_id the core resolves, a metadata document URL.
     */
    private const MAX_SEARCH = 2048;

    /**
     * The origin filter values and the client type each one stands for.
     *
     * @var array<string, \CakeDC\OAuth\Server\Client\ClientType>
     */
    private const ORIGINS = [
        'manual' => ClientType::Registered,
        'dynamic' => ClientType::Dynamic,
        'metadata' => ClientType::MetadataDocument,
    ];

    /**
     * The session key that keeps a client's credentials, its plaintext secret included, from the request that made
     * them until the credentials page shows them, once.
     */
    private const CREDENTIALS_KEY = 'OAuthServer.admin.credentials';

    /**
     * The session key of the short message the next client page shows once (what was just done).
     */
    private const NOTICE_KEY = 'OAuthServer.admin.notice';

    /**
     * At most this many redirect URI inputs on a client form, as many URIs as the core registers.
     */
    private const MAX_URI_ROWS = 10;

    /**
     * The kinds of the new client form, and what each one registers.
     *
     * @var array<string, array{confidential: bool, grantTypes: list<string>, applicationType: \CakeDC\OAuth\Server\Client\ApplicationType}>
     */
    private const KINDS = [
        // A web application with a server: it keeps a secret and signs people in.
        'web' => [
            'confidential' => true,
            'grantTypes' => [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
            'applicationType' => ApplicationType::Web,
        ],
        // A browser application (an SPA): public, PKCE only.
        'browser' => [
            'confidential' => false,
            'grantTypes' => [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
            'applicationType' => ApplicationType::Web,
        ],
        // A mobile or desktop application: public, and its redirect URIs may be loopback http or private-use schemes.
        'native' => [
            'confidential' => false,
            'grantTypes' => [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
            'applicationType' => ApplicationType::Native,
        ],
        // A service without a user: a secret, client credentials only, no redirect URIs.
        'service' => [
            'confidential' => true,
            'grantTypes' => [GrantType::CLIENT_CREDENTIALS],
            'applicationType' => ApplicationType::Web,
        ],
    ];

    /**
     * What the new client form shows before anything is typed.
     *
     * @var array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool}
     */
    private const NEW_CLIENT = [
        'name' => '',
        'kind' => 'web',
        'redirect_uris' => [],
        'scopes_mode' => 'any',
        'scopes' => [],
        'introspection' => false,
    ];

    private ?AuthorizationServer $server = null;

    private ?ResourceOwner $owner = null;

    /**
     * @return void
     */
    public function initialize(): void
    {
        parent::initialize();
        // Around the whole request: beforeFilter() and its redirect, the action, and the errors they raise.
        $this->middleware($this->withHeadersOnEveryAnswer(...));
    }

    /**
     * The gate, before every action and for every method, POST included: the server is built (503 while the
     * configuration is invalid), somebody is signed in with the application's browser login (the login page
     * otherwise, which sends them back here), `OAuthServer.admin.canManage` returns exactly true for that person as
     * the user provider reloads them, and the request, and a request that may change something went through
     * CakePHP's CSRF protection (403 otherwise).
     *
     * @param \Cake\Event\EventInterface<\Cake\Controller\Controller> $event The event.
     * @return void
     * @throws \Cake\Http\Exception\ServiceUnavailableException While the configuration is invalid.
     * @throws \Cake\Http\Exception\ForbiddenException When canManage does not accept the person.
     * @throws \Cake\Http\Exception\NotFoundException When `OAuthServer.admin.enabled` is not true, however the
     *   request was routed here.
     */
    public function beforeFilter(EventInterface $event): void
    {
        parent::beforeFilter($event);
        if (Configure::read('OAuthServer.admin.enabled') !== true) {
            throw new NotFoundException();
        }
        $config = PluginConfig::fromConfigure();
        $factory = new ServerFactory($config);
        try {
            $this->server = $factory->create($this->request);
            $context = $factory->userContext();
            $canManage = $config->admin()['canManage'];
        } catch (Throwable $e) {
            $this->logUnavailable($e);
            throw $this->unavailablePage();
        }
        $owner = $context->currentOwner($this->request);
        if ($owner === null) {
            $event->setResult($context->loginResponse($this->request, $this->returnTo()));
            $event->stopPropagation();

            return;
        }
        if (!$this->canManage($canManage, $owner) || !$this->wentThroughCsrfProtection()) {
            throw new ForbiddenException(__d('oauth_server', 'You are not allowed to manage OAuth clients.'));
        }
        $this->owner = $owner;
    }

    /**
     * Renders the pages in the layout of `OAuthServer.admin.layout`: the plugin's when null, none when false.
     *
     * @param \Cake\Event\EventInterface<\Cake\Controller\Controller> $event The event.
     * @return void
     */
    public function beforeRender(EventInterface $event): void
    {
        parent::beforeRender($event);
        $layout = $this->layout();
        if ($layout === false) {
            $this->viewBuilder()->disableAutoLayout();
        } else {
            $this->viewBuilder()->setLayout($layout ?? self::PLUGIN_LAYOUT);
        }
    }

    /**
     * GET {prefix}/admin/clients: one page of clients, newest first, filtered by `q` (a part of the name, or a whole
     * client_id), `origin` (all, manual, dynamic, metadata) and `status` (active, revoked, all). Only reads.
     *
     * Sets `clients` (core Client objects), `paging` (page, pages, count) and `filters` (q, origin, status).
     *
     * @return void
     */
    public function index(): void
    {
        $this->admin();
        $filters = $this->listFilters();
        $table = $this->clientsTable();
        $query = $table->find()->select(['id']);
        $type = self::ORIGINS[$filters['origin']] ?? null;
        if ($type !== null) {
            $query->where(['type' => $type->value]);
        }
        if ($filters['status'] === 'active') {
            $query->where(['revoked_at IS' => null]);
        } elseif ($filters['status'] === 'revoked') {
            $query->where(['revoked_at IS NOT' => null]);
        }
        if ($filters['q'] !== '') {
            // A name has the text in it, whatever the case on every database (% and _ are the person's own characters), or the client_id is exactly it.
            $query->where(new QueryExpression("(LOWER(name) LIKE :like ESCAPE '!' OR client_id_hash = :hash)"))
                ->bind(':like', '%' . preg_replace('/[!%_]/', '!$0', mb_strtolower($filters['q'])) . '%', 'string')
                ->bind(':hash', TokenGenerator::hash($filters['q']), 'string');
        }
        $count = $query->count();
        $pages = max(1, (int)ceil($count / self::PAGE_SIZE));
        $page = min($pages, max(1, (int)filter_var($this->request->getQuery('page'), FILTER_VALIDATE_INT)));
        $ids = $query
            ->order(['created' => 'DESC', 'id' => 'ASC'])
            ->limit(self::PAGE_SIZE)
            ->offset(($page - 1) * self::PAGE_SIZE)
            ->all()
            ->extract('id')
            ->toList();
        $storage = $this->storage();
        $clients = [];
        foreach ($ids as $id) {
            $client = $storage->findClientById((string)$id);
            if ($client instanceof Client) {
                $clients[] = $client;
            }
        }
        $this->set(['clients' => $clients, 'paging' => compact('page', 'pages', 'count'), 'filters' => $filters]);
    }

    /**
     * GET {prefix}/admin/clients/{id}: a client's page (templates/OAuthClients/view.php), with the buttons that fit it.
     *
     * Sets `client` (the core Client), `connectedPeople` (how many different people have a live token of it: not
     * revoked, not expired, not a client credentials token), `canEdit` (registered by hand, not revoked),
     * `canRegenerate` (registered by hand, confidential, not revoked), `canRevoke` (not revoked, and not a metadata
     * document client: its application is blocked with `cimd.allowedHosts` or `cimd.enabled`), `canEndSessions` (a
     * metadata document client, not revoked) and `notice` (the message of the change that led here, shown once, or
     * null). Only reads, apart from taking the notice out of the session.
     *
     * @param string $id The client's internal id (a UUID by the route).
     * @return void
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client.
     */
    public function view(string $id): void
    {
        $this->admin();
        $client = $this->client($id);
        $notice = $this->request->is('get') ? $this->request->getSession()->consume(self::NOTICE_KEY) : null;
        $this->set([
            'client' => $client,
            'connectedPeople' => $this->connectedPeople($client),
            'canEdit' => self::canEdit($client),
            'canRegenerate' => self::canRegenerate($client),
            'canRevoke' => self::canRevoke($client),
            'canEndSessions' => self::canEndSessions($client),
            'notice' => is_string($notice) ? $notice : null,
        ]);
    }

    /**
     * Whether a client can be edited here: registered by hand and not revoked.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return bool
     */
    private static function canEdit(Client $client): bool
    {
        return $client->type === ClientType::Registered && !$client->isRevoked();
    }

    /**
     * Whether a client's secret can be regenerated here: registered by hand, confidential, not revoked.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return bool
     */
    private static function canRegenerate(Client $client): bool
    {
        return self::canEdit($client) && $client->authMethod !== ClientAuthMethod::None;
    }

    /**
     * Whether a client can be revoked here: not revoked, and not a metadata document client (revoking one would
     * lock its application out for everyone, for good; it is blocked with `cimd.allowedHosts` or `cimd.enabled`).
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return bool
     */
    private static function canRevoke(Client $client): bool
    {
        return !$client->isRevoked() && $client->type !== ClientType::MetadataDocument;
    }

    /**
     * Whether every session of a client can be ended here: a metadata document client, not revoked.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return bool
     */
    private static function canEndSessions(Client $client): bool
    {
        return $client->type === ClientType::MetadataDocument && !$client->isRevoked();
    }

    /**
     * GET/POST {prefix}/admin/clients/{id}/edit: the edit form of a client registered by hand
     * (templates/OAuthClients/form.php, the kind shown as text).
     *
     * A POST takes the name, redirect URIs, scopes and introspection from the form and nothing else (the kind, grant
     * types and application type stay as the client has them, whatever is posted, and so do the redirect URIs of a
     * client without the authorization code grant), and sends them to the core (`ClientRegistrar::update()`). A POST
     * with `more` shows one more URI row and saves nothing. A refusal shows the form again, as typed, with the message
     * next to its field. On success the change is logged on the `oauth` scope (the administrator and the client_id),
     * a notice waits for the client page, and the answer is a 303 to it.
     *
     * @param string $id The client's internal id (a UUID by the route).
     * @return \Cake\Http\Response|null
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client, or it cannot be edited (not
     *   registered by hand, or revoked).
     */
    public function edit(string $id): ?Response
    {
        $this->admin();
        $client = $this->client($id);
        if (!self::canEdit($client)) {
            throw new NotFoundException();
        }
        $kind = self::kindOf($client);
        $form = [
            'values' => [
                'name' => $client->name,
                'kind' => $kind,
                'redirect_uris' => $client->redirectUris,
                'scopes_mode' => $client->scopes === null ? 'any' : 'some',
                'scopes' => $client->scopes ?? [],
                'introspection' => $client->allowIntrospection,
            ],
            'errors' => [],
            'rows' => 0,
        ];
        $more = false;
        if ($this->request->is('post')) {
            $form = $this->postedClientForm(false);
            $form['values']['kind'] = $kind;
            $more = $this->request->getData('more') !== null;
            if ($more) {
                $form['errors'] = [];
            } elseif ($form['errors'] === []) {
                try {
                    return $this->updateClient($client, $form['values']);
                } catch (InvalidClientException $e) {
                    $form['errors'] = self::clientErrors($e, $form['values']['redirect_uris']);
                } catch (ClientNotEditableException) {
                    // Revoked or gone since it was read.
                    throw new NotFoundException();
                }
            }
        }
        $removed = array_values(array_diff($client->scopes ?? [], array_keys($this->scopeChoices())));

        return $this->renderClientForm(
            __d('oauth_server', 'Edit {0}', $client->name),
            ['_name' => 'oauth.admin.clients.edit', 'id' => $client->id],
            __d('oauth_server', 'Save changes'),
            false,
            $form['values'],
            $form['errors'],
            self::uriRows(count($form['values']['redirect_uris']), $form['rows'], $more),
            $removed,
            $client->name,
        );
    }

    /**
     * Saves a valid edit form through the core, logs it, leaves the notice for the client page and sends the browser
     * there (303).
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client being edited.
     * @param array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool} $values The form, with the client's kind.
     * @return \Cake\Http\Response|null The redirect; null when a `Controller.beforeRedirect` listener stopped it.
     * @throws \CakeDC\OAuth\Server\Exception\InvalidClientException When the core refuses it; nothing is stored then.
     * @throws \CakeDC\OAuth\Server\Exception\ClientNotEditableException When it was revoked or removed meanwhile.
     */
    private function updateClient(Client $client, array $values): ?Response
    {
        $updated = $this->server()->clientRegistrar()->update(
            $client,
            $values['name'],
            // Without the authorization code grant the form has no redirect URIs: the stored ones stay, whatever was
            // posted, as `oauth client edit` refuses to change them.
            $client->allowsGrant(GrantType::AUTHORIZATION_CODE) ? $values['redirect_uris'] : $client->redirectUris,
            self::scopesFor($values),
            // Introspection needs a secret: ignored for a public client.
            $client->authMethod !== ClientAuthMethod::None && $values['introspection'],
        );
        $this->request->getSession()->write(self::NOTICE_KEY, __d('oauth_server', 'The changes were saved.'));
        (new CakeLogger())->info('The administrator {admin} updated the OAuth client {client_id}.', [
            'admin' => $this->admin()->subject,
            'client_id' => $updated->clientId,
        ]);

        return $this->redirect(['_name' => 'oauth.admin.clients.view', 'id' => $updated->id], 303);
    }

    /**
     * GET/POST {prefix}/admin/clients/{id}/secret: regenerates the secret of a confidential client registered by hand.
     *
     * A GET asks first (templates/OAuthClients/confirm.php): the current secret stops working at once, and tokens
     * already issued stay valid. A POST replaces it through the core (`ClientRegistrar::regenerateSecret()`), keeps the
     * new one in the session for the credentials page, logs it on the `oauth` scope (the administrator and the
     * client_id, never the secret), and answers with a 303 to that page, which shows it once.
     *
     * @param string $id The client's internal id (a UUID by the route).
     * @return \Cake\Http\Response|null
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client, or its page does not offer this
     *   (public, not registered by hand, or revoked, also when that changed meanwhile).
     */
    public function secret(string $id): ?Response
    {
        $this->admin();
        $client = $this->client($id);
        if (!self::canRegenerate($client)) {
            throw new NotFoundException();
        }
        if (!$this->request->is('post')) {
            return $this->confirm($client, 'secret');
        }
        try {
            $regenerated = $this->server()->clientRegistrar()->regenerateSecret($client);
        } catch (ClientNotEditableException) {
            // Revoked or gone since it was read.
            throw new NotFoundException();
        }
        $this->keepCredentials($regenerated['client'], $regenerated['secret'], true);
        (new CakeLogger())->info('The administrator {admin} regenerated the secret of the OAuth client {client_id}.', [
            'admin' => $this->admin()->subject,
            'client_id' => $regenerated['client']->clientId,
        ]);

        return $this->redirect(['_name' => 'oauth.admin.clients.credentials'], 303);
    }

    /**
     * GET/POST {prefix}/admin/clients/{id}/revoke: revokes a client registered by hand or self-registered, for good.
     *
     * A GET asks first (templates/OAuthClients/confirm.php): it is permanent and ends every token of the client, and
     * how many people are connected through it. A POST revokes it through the core (`ClientRegistrar::revoke()`,
     * which also ends its tokens and pending codes), logs it on the `oauth` scope (the administrator, the client_id
     * and how many tokens ended), leaves a notice for the client page and answers with a 303 to it. A metadata
     * document client has no such page: see sessions().
     *
     * @param string $id The client's internal id (a UUID by the route).
     * @return \Cake\Http\Response|null
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client, or it is revoked already, or it is
     *   a metadata document client.
     */
    public function revoke(string $id): ?Response
    {
        $this->admin();
        $client = $this->client($id);
        if (!self::canRevoke($client)) {
            throw new NotFoundException();
        }
        if (!$this->request->is('post')) {
            return $this->confirm($client, 'revoke');
        }
        try {
            $tokens = $this->server()->clientRegistrar()->revoke($client);
        } catch (ClientNotEditableException) {
            // Gone since it was read.
            throw new NotFoundException();
        }
        $this->request->getSession()->write(
            self::NOTICE_KEY,
            __d('oauth_server', 'The client was revoked, and its tokens no longer work.'),
        );
        (new CakeLogger())->info(
            'The administrator {admin} revoked the OAuth client {client_id}, ending {tokens} token(s).',
            ['admin' => $this->admin()->subject, 'client_id' => $client->clientId, 'tokens' => $tokens],
        );

        return $this->redirect(['_name' => 'oauth.admin.clients.view', 'id' => $client->id], 303);
    }

    /**
     * GET/POST {prefix}/admin/clients/{id}/sessions: ends every session of a metadata document client.
     *
     * A GET asks first (templates/OAuthClients/confirm.php): every token of the application is revoked, the
     * application can still connect, and blocking it is done with `cimd.allowedHosts` or `cimd.enabled` (revoking it
     * for good with `bin/cake oauth client revoke`). A POST revokes its tokens and pending codes through the core
     * (`TokenRevoker::revokeAllForClient()`) and leaves the client as it is, logs it on the `oauth` scope (the
     * administrator, the client_id and how many tokens ended), leaves a notice for the client page and answers with
     * a 303 to it.
     *
     * @param string $id The client's internal id (a UUID by the route).
     * @return \Cake\Http\Response|null
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client, or it is not a metadata document
     *   client, or it is revoked.
     */
    public function sessions(string $id): ?Response
    {
        $this->admin();
        $client = $this->client($id);
        if (!self::canEndSessions($client)) {
            throw new NotFoundException();
        }
        if (!$this->request->is('post')) {
            return $this->confirm($client, 'sessions');
        }
        $tokens = $this->server()->tokenRevoker()->revokeAllForClient($client);
        $this->request->getSession()->write(
            self::NOTICE_KEY,
            __d('oauth_server', 'Every session of the application was ended. It can still connect.'),
        );
        (new CakeLogger())->info(
            'The administrator {admin} ended every session of the OAuth client {client_id}: {tokens} token(s) revoked.',
            ['admin' => $this->admin()->subject, 'client_id' => $client->clientId, 'tokens' => $tokens],
        );

        return $this->redirect(['_name' => 'oauth.admin.clients.view', 'id' => $client->id], 303);
    }

    /**
     * Renders templates/OAuthClients/confirm.php: what $operation will do to the client, and the form that does it.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @param string $operation `secret`, `revoke` or `sessions`, the action the form posts to.
     * @return \Cake\Http\Response
     */
    private function confirm(Client $client, string $operation): Response
    {
        $this->set([
            'client' => $client,
            'operation' => $operation,
            'connectedPeople' => $this->connectedPeople($client),
        ]);

        return $this->render('confirm');
    }

    /**
     * The client with this internal id, as the server's storage reads it.
     *
     * @param string $id The internal id.
     * @return \CakeDC\OAuth\Server\Client\Client
     * @throws \Cake\Http\Exception\NotFoundException When there is no such client.
     */
    private function client(string $id): Client
    {
        return $this->storage()->findClientById($id) ?? throw new NotFoundException();
    }

    /**
     * How many different people have a live token of the client: not revoked, not expired, and not the token of a
     * client itself (client credentials).
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return int
     */
    private function connectedPeople(Client $client): int
    {
        $this->server();

        return $this->fetchTable('CakeDC/OAuthServer.OauthTokens')->find()
            ->select(['subject'])
            ->distinct(['subject'])
            ->where([
                'oauth_client_id' => $client->id,
                'subject_type' => SubjectType::User->value,
                'revoked_at IS' => null,
                'OR' => ['expires_at IS' => null, 'expires_at >' => $this->server()->clock()->now()],
            ])
            ->count();
    }

    /**
     * The kind of the new client form that a client registered by hand corresponds to, the reverse of KINDS: without
     * the authorization code grant it is a service (it has no use for redirect URIs); otherwise a client with a
     * secret is a web application, and a public one is a mobile or desktop application when its application type
     * says so, a browser application otherwise.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @return string
     */
    private static function kindOf(Client $client): string
    {
        return match (true) {
            !$client->allowsGrant(GrantType::AUTHORIZATION_CODE) => 'service',
            $client->authMethod !== ClientAuthMethod::None => 'web',
            $client->applicationType === ApplicationType::Native => 'native',
            default => 'browser',
        };
    }

    /**
     * The filters of the list, from the query string; what is not one of the known values is the default.
     *
     * @return array{q: string, origin: string, status: string}
     */
    private function listFilters(): array
    {
        $q = $this->request->getQuery('q');
        $origin = $this->request->getQuery('origin');
        $status = $this->request->getQuery('status');

        return [
            'q' => is_string($q) ? mb_substr(trim($q), 0, self::MAX_SEARCH) : '',
            'origin' => is_string($origin) && ($origin === 'all' || isset(self::ORIGINS[$origin])) ? $origin : 'all',
            'status' => in_array($status, ['active', 'revoked', 'all'], true) ? (string)$status : 'active',
        ];
    }

    /**
     * GET/POST {prefix}/admin/clients/new: the new client form (templates/OAuthClients/form.php).
     *
     * A POST with `more` shows the form again with one more redirect URI row and saves nothing. Any other POST
     * registers the client through the core (`ClientRegistrar::create()`) with what the chosen kind stands for (see
     * KINDS); on success the credentials go to the session for the credentials page, the creation is logged on the
     * `oauth` scope, and the answer is a 303 to that page. A refusal shows the form again, as typed, with the message
     * next to the field that caused it, and stores nothing.
     *
     * @return \Cake\Http\Response|null
     */
    public function add(): ?Response
    {
        $this->admin();
        $form = ['values' => self::NEW_CLIENT, 'errors' => [], 'rows' => 0];
        $more = false;
        if ($this->request->is('post')) {
            $form = $this->postedClientForm(true);
            $more = $this->request->getData('more') !== null;
            if ($more) {
                // Nothing is checked yet: the person is still typing.
                $form['errors'] = [];
            } elseif ($form['errors'] === []) {
                try {
                    return $this->createClient($form['values']);
                } catch (InvalidClientException $e) {
                    $form['errors'] = self::clientErrors($e, $form['values']['redirect_uris']);
                }
            }
        }

        return $this->renderClientForm(
            __d('oauth_server', 'New OAuth client'),
            ['_name' => 'oauth.admin.clients.add'],
            __d('oauth_server', 'Create client'),
            true,
            $form['values'],
            $form['errors'],
            self::uriRows(count($form['values']['redirect_uris']), $form['rows'], $more),
        );
    }

    /**
     * GET {prefix}/admin/clients/credentials: a client's credentials, shown once
     * (templates/OAuthClients/credentials.php).
     *
     * The page takes them out of the session as it shows them, so a reload, a second tab or the back button finds
     * nothing and says they were already shown. Only a GET takes them: a HEAD, which shows nobody anything, leaves
     * them for the GET that follows. They are shown only to the administrator who created the client or regenerated
     * the secret: anybody else signed in on that browser meanwhile gets the "already shown" page, and the
     * credentials are discarded. A client revoked or removed since then shows nothing either, and says so.
     *
     * Sets `client` (the core Client, or null when there is nothing to show), `secret` (its plaintext secret, or null
     * for a public client and when there is nothing to show), `regenerated` (true when the secret was just
     * regenerated, false when the client was just created or there is nothing to show), `clientGone` (true when the
     * credentials were for a client that has been revoked or removed since) and `endpoints` (issuer, authorization,
     * token and metadata URLs, from the server's settings).
     *
     * @return void
     */
    public function credentials(): void
    {
        $admin = $this->admin();
        $config = $this->server()->config();
        $client = null;
        $secret = null;
        $regenerated = false;
        $gone = false;
        $stored = $this->request->is('get') ? $this->request->getSession()->consume(self::CREDENTIALS_KEY) : null;
        if (
            is_array($stored)
            && is_string($stored['id'] ?? null)
            && ($stored['admin'] ?? null) === $admin->subject
        ) {
            $client = $this->storage()->findClientById($stored['id']);
            if ($client === null || $client->isRevoked()) {
                $client = null;
                $gone = true;
            } else {
                $secret = is_string($stored['secret'] ?? null) ? $stored['secret'] : null;
                $regenerated = ($stored['regenerated'] ?? null) === true;
            }
        }
        $this->set([
            'client' => $client,
            'secret' => $secret,
            'regenerated' => $regenerated,
            'clientGone' => $gone,
            'endpoints' => [
                'issuer' => $config->issuer,
                'authorization' => $config->endpointUrl('authorize'),
                'token' => $config->endpointUrl('token'),
                'metadata' => $config->metadataUrl(),
            ],
        ]);
    }

    /**
     * Registers the client of a valid new client form, keeps its credentials in the session for the credentials
     * page, logs the creation, and sends the browser there (303, so a reload does not post again).
     *
     * The plaintext secret goes to that session key and nowhere else: not to the log, a flash message or the
     * redirect.
     *
     * @param array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool} $values The form, with a known kind.
     * @return \Cake\Http\Response|null The redirect; null when a `Controller.beforeRedirect` listener stopped it.
     * @throws \CakeDC\OAuth\Server\Exception\InvalidClientException When the core refuses it; nothing is stored then.
     */
    private function createClient(array $values): ?Response
    {
        $kind = self::KINDS[$values['kind']];
        $created = $this->server()->clientRegistrar()->create(
            $values['name'],
            // A service has no redirect URIs, whatever was typed.
            $values['kind'] === 'service' ? [] : $values['redirect_uris'],
            $kind['confidential'],
            $kind['grantTypes'],
            self::scopesFor($values),
            // Introspection needs a secret: ignored for the public kinds.
            $kind['confidential'] && $values['introspection'],
            $kind['applicationType'],
        );
        $client = $created['client'];
        $this->keepCredentials($client, $created['secret'], false);
        (new CakeLogger())->info('The administrator {admin} created the OAuth client {client_id}.', [
            'admin' => $this->admin()->subject,
            'client_id' => $client->clientId,
        ]);

        return $this->redirect(['_name' => 'oauth.admin.clients.credentials'], 303);
    }

    /**
     * Keeps a client's credentials in the session for the credentials page, with the subject of the administrator
     * who may see them and whether the secret was regenerated (the client is new otherwise). The plaintext secret
     * goes to this session key and nowhere else.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client.
     * @param string|null $secret Its plaintext secret; null for a public client.
     * @param bool $regenerated True after a new secret, false after a creation.
     * @return void
     */
    private function keepCredentials(Client $client, #[SensitiveParameter] ?string $secret, bool $regenerated): void
    {
        $this->request->getSession()->write(self::CREDENTIALS_KEY, [
            'id' => $client->id,
            'secret' => $secret,
            'admin' => $this->admin()->subject,
            'regenerated' => $regenerated,
        ]);
    }

    /**
     * Reads a posted client form: the values to show again, what is wrong with their shape, and how many redirect URI
     * rows were posted.
     *
     * Tampered input is a field error, never a 500: a kind that is not one of KINDS, redirect URIs or scopes that are
     * not a list of strings, "only these scopes" with none. The redirect URIs are trimmed and the empty ones dropped;
     * the core checks the rest (see clientErrors()). The edit form, which has no kind, reads its POST with $withKind
     * false.
     *
     * @param bool $withKind Whether the form has the kind; without it the kind stays '' and a posted one is ignored.
     * @return array{values: array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool}, errors: array<string, string>, rows: int}
     */
    private function postedClientForm(bool $withKind): array
    {
        $errors = [];
        $kind = '';
        if ($withKind) {
            $posted = $this->request->getData('kind');
            $kind = is_string($posted) && isset(self::KINDS[$posted]) ? $posted : '';
            if ($kind === '') {
                $errors['kind'] = __d('oauth_server', 'Choose the kind of application.');
            }
        }
        $rows = 0;
        $uris = self::strings($this->request->getData('redirect_uris'));
        if ($uris === null) {
            $errors['redirect_uris'] = __d('oauth_server', 'Enter each redirect URI in a field of its own.');
            $uris = [];
        } else {
            $rows = count($uris);
            $uris = array_values(array_filter(array_map('trim', $uris), fn(string $uri): bool => $uri !== ''));
        }
        $mode = $this->request->getData('scopes_mode') === 'some' ? 'some' : 'any';
        $scopes = self::strings($this->request->getData('scopes'));
        if ($mode === 'some' && $scopes === null) {
            $errors['scopes'] = __d('oauth_server', 'Choose the scopes from the list.');
        } elseif ($mode === 'some' && $scopes === []) {
            $errors['scopes'] = __d('oauth_server', 'Choose at least one scope, or allow any scope.');
        }
        $name = $this->request->getData('name');

        return [
            'values' => [
                'name' => is_string($name) ? $name : '',
                'kind' => $kind,
                'redirect_uris' => $uris,
                'scopes_mode' => $mode,
                'scopes' => array_values(array_unique($scopes ?? [])),
                'introspection' => filter_var($this->request->getData('introspection'), FILTER_VALIDATE_BOOL),
            ],
            'errors' => $errors,
            'rows' => $rows,
        ];
    }

    /**
     * A posted list of strings: [] when it was not posted, null when it is anything but an array of strings (a string,
     * a nested array).
     *
     * @param mixed $value The posted value.
     * @return list<string>|null
     */
    private static function strings(mixed $value): ?array
    {
        if ($value === null) {
            return [];
        }
        if (!is_array($value)) {
            return null;
        }
        $strings = [];
        foreach ($value as $one) {
            if (!is_string($one)) {
                return null;
            }
            $strings[] = $one;
        }

        return $strings;
    }

    /**
     * The scopes argument of the core for a client form: null for any scope, otherwise the chosen ones.
     *
     * @param array{scopes_mode: string, scopes: list<string>} $values The form.
     * @return list<string>|null
     */
    private static function scopesFor(array $values): ?array
    {
        return $values['scopes_mode'] === 'some' ? $values['scopes'] : null;
    }

    /**
     * Where the core's refusal shows on a client form, by the error keys of form.php: next to the redirect URI it
     * names (`redirect_uris.N`), next to the URI list, the name, the scopes or the introspection box, and at the top
     * of the form (`form`) for a field the form has no input for (the grant types).
     *
     * @param \CakeDC\OAuth\Server\Exception\InvalidClientException $e The refusal.
     * @param list<string> $uris The redirect URIs as the form shows them again.
     * @return array<string, string>
     */
    private static function clientErrors(InvalidClientException $e, array $uris): array
    {
        $field = match ($e->field) {
            InvalidClientException::FIELD_NAME => 'name',
            InvalidClientException::FIELD_REDIRECT_URIS => 'redirect_uris',
            InvalidClientException::FIELD_SCOPES => 'scopes',
            InvalidClientException::FIELD_INTROSPECTION => 'introspection',
            default => 'form',
        };
        if ($field === 'redirect_uris' && $e->redirectUri !== null) {
            $index = array_search($e->redirectUri, $uris, true);
            if (is_int($index) && $index < self::MAX_URI_ROWS) {
                $field = 'redirect_uris.' . $index;
            }
        }

        return [$field => $e->getMessage()];
    }

    /**
     * How many redirect URI inputs a client form shows: the URIs and one spare empty row; one more than were posted
     * when the person asked for another; never more than MAX_URI_ROWS.
     *
     * @param int $uris How many URIs the form holds.
     * @param int $posted How many rows were posted.
     * @param bool $more Whether "Add another URI" was pressed.
     * @return int
     */
    private static function uriRows(int $uris, int $posted, bool $more): int
    {
        $rows = max(1, $uris) + 1;
        if ($more) {
            $rows = max($rows, $posted + 1);
        }

        return min(self::MAX_URI_ROWS, $rows);
    }

    /**
     * Renders templates/OAuthClients/form.php, the form of a client registered by hand.
     *
     * @param string $title The page title and heading.
     * @param array<string, mixed> $action The route the form posts to.
     * @param string $submit The label of the button that saves.
     * @param bool $chooseKind Whether the kind is a choice (the new client form) or shown as text (the edit form).
     * @param array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool} $values The form.
     * @param array<string, string> $errors Messages by field (see clientErrors()).
     * @param int $rows How many redirect URI inputs to show.
     * @param list<string> $removedScopes The client's stored scopes that are not configured any more.
     * @param string|null $clientName The name of the client being edited, quoted in the heading; null for a new one.
     * @return \Cake\Http\Response
     */
    private function renderClientForm(
        string $title,
        array $action,
        string $submit,
        bool $chooseKind,
        array $values,
        array $errors,
        int $rows,
        array $removedScopes = [],
        ?string $clientName = null,
    ): Response {
        $this->set([
            'formTitle' => $title,
            'formAction' => $action,
            'submitLabel' => $submit,
            'chooseKind' => $chooseKind,
            'values' => $values,
            'errors' => $errors,
            'uriRows' => $rows,
            'canAddUri' => $rows < self::MAX_URI_ROWS,
            'scopeChoices' => $this->scopeChoices(),
            'removedScopes' => $removedScopes,
            'clientName' => $clientName,
        ]);

        return $this->render('form');
    }

    /**
     * The scopes of the configured resources, by name, with the first description given for each.
     *
     * @return array<string, string>
     */
    private function scopeChoices(): array
    {
        $choices = [];
        foreach ($this->server()->config()->resources->all() as $resource) {
            foreach ($resource->scopes as $name => $description) {
                $choices[(string)$name] ??= $description;
            }
        }

        return $choices;
    }

    /**
     * The storage the server uses, for reading clients as the core's objects.
     *
     * @return \CakeDC\OAuthServer\Storage\OrmStorage
     */
    protected function storage(): OrmStorage
    {
        $this->server();

        return new OrmStorage();
    }

    /**
     * The clients table (its name follows the plugin's configurable table prefix).
     *
     * @return \Cake\ORM\Table
     */
    protected function clientsTable(): Table
    {
        $this->server();

        return $this->fetchTable('CakeDC/OAuthServer.OauthClients');
    }

    /**
     * The server, as the gate built it for this request.
     *
     * @return \CakeDC\OAuth\Server\AuthorizationServer
     * @throws \LogicException Before the gate ran.
     */
    protected function server(): AuthorizationServer
    {
        return $this->server ?? throw new LogicException('The admin gate has not run.');
    }

    /**
     * The person the gate let in.
     *
     * @return \CakeDC\OAuth\Server\Owner\ResourceOwner
     * @throws \LogicException Before the gate ran.
     */
    protected function admin(): ResourceOwner
    {
        return $this->owner ?? throw new LogicException('The admin gate has not run.');
    }

    /**
     * $response with the headers of every admin answer: the core's page headers, and the Content-Security-Policy of
     * the configured layout.
     *
     * @template T of \Psr\Http\Message\ResponseInterface
     * @param T $response The response.
     * @return T
     */
    protected function withAdminHeaders(ResponseInterface $response): ResponseInterface
    {
        foreach ($this->adminHeaders() as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response;
    }

    /**
     * Controller middleware that gives every answer the admin headers: the responses of the gate and the actions, and
     * the HTTP errors they raise (403, 404, 503), which the application's error page renders outside this controller,
     * so the headers travel with the exception. Cake's exception renderer sends them.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request The request.
     * @param \Psr\Http\Server\RequestHandlerInterface $handler Runs the gate and the action.
     * @return \Psr\Http\Message\ResponseInterface
     * @throws \Cake\Http\Exception\HttpException The error of the gate or the action, with the headers.
     */
    private function withHeadersOnEveryAnswer(
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        try {
            $response = $handler->handle($request);
        } catch (HttpException $e) {
            $e->setHeaders(array_merge($e->getHeaders(), $this->adminHeaders()));

            throw $e;
        }

        return $this->withAdminHeaders($response);
    }

    /**
     * The headers of every admin answer, by name.
     *
     * Taken from the core's page, so they follow the core; the Content-Security-Policy is relaxed for an application
     * layout like the other pages' (see PageCsp::forLayout()), never to run scripts.
     *
     * @return array<non-empty-string, string>
     */
    private function adminHeaders(): array
    {
        $page = (new HttpResponder(new ResponseFactory(), new StreamFactory()))->page('');
        $headers = [];
        foreach (self::PAGE_HEADERS as $name) {
            if ($page->hasHeader($name)) {
                $headers[$name] = $page->getHeaderLine($name);
            }
        }
        $csp = PageCsp::forLayout($this->layout());
        if ($csp !== null) {
            $headers['Content-Security-Policy'] = $csp;
        }

        return $headers;
    }

    /**
     * `OAuthServer.admin.layout`; the plugin's layout (null) while the admin settings cannot be read, as on the 503.
     *
     * @return string|false|null
     */
    private function layout(): string|false|null
    {
        try {
            return PluginConfig::fromConfigure()->admin()['layout'];
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Whether `OAuthServer.admin.canManage` returns exactly true for $owner. Anything else refuses. A callable that
     * is missing, throws or returns something other than a bool is a mistake to fix, so that is also logged on the
     * `oauth` scope (the person's subject, the path, and what went wrong; never the request's data).
     *
     * @param callable|null $canManage The setting.
     * @param \CakeDC\OAuth\Server\Owner\ResourceOwner $owner The person signed in, as the user provider reloads them.
     * @return bool
     */
    private function canManage(?callable $canManage, ResourceOwner $owner): bool
    {
        $context = ['path' => $this->request->getUri()->getPath(), 'subject' => $owner->subject];
        if ($canManage === null) {
            (new CakeLogger())->error(
                'OAuthServer.admin.canManage is not set, so nobody may use the client admin pages: {subject} was '
                . 'refused at {path}.',
                $context,
            );

            return false;
        }
        try {
            $allowed = $canManage($owner->identity, $this->request);
        } catch (Throwable $e) {
            (new CakeLogger())->error(
                'OAuthServer.admin.canManage threw {class}: {message} {subject} was refused at {path}.',
                $context + ['class' => $e::class, 'message' => $e->getMessage(), 'exception' => $e],
            );

            return false;
        }
        if (!is_bool($allowed)) {
            (new CakeLogger())->error(
                'OAuthServer.admin.canManage returned {type}, not true or false: {subject} was refused at {path}.',
                $context + ['type' => get_debug_type($allowed)],
            );

            return false;
        }

        return $allowed;
    }

    /**
     * Whether the request is a GET or a HEAD, which change nothing, or went through CakePHP's CSRF protection.
     *
     * `CsrfProtectionMiddleware` and `SessionCsrfProtectionMiddleware` set the `csrfToken` attribute once they have
     * run and checked the token; a request their skip callback skips, or an application without either, has none.
     * The admin forms rely on that protection, so without it a change is refused, and logged on the `oauth` scope as
     * a setup to fix.
     *
     * @return bool
     */
    private function wentThroughCsrfProtection(): bool
    {
        $method = $this->request->getMethod();
        $token = $this->request->getAttribute('csrfToken');
        if (in_array($method, ['GET', 'HEAD'], true) || is_string($token) && $token !== '') {
            return true;
        }
        (new CakeLogger())->warning(
            "The OAuth client admin pages need CakePHP's CSRF middleware on their routes: {method} {path} did not go "
            . 'through it and was refused.',
            ['method' => $method, 'path' => $this->request->getUri()->getPath()],
        );

        return false;
    }

    /**
     * Where the login sends the person back: this page, application-relative (the login adds the base directory),
     * with its query.
     *
     * @return string
     */
    private function returnTo(): string
    {
        $uri = $this->request->getUri();
        $query = $uri->getQuery();

        return '/' . ltrim($uri->getPath(), '/') . ($query === '' ? '' : '?' . $query);
    }
}

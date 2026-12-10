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
use Cake\Http\ResponseFactory;
use Cake\Http\StreamFactory;
use Cake\ORM\Locator\LocatorAwareTrait;
use Cake\ORM\Table;
use CakeDC\OAuth\Server\AuthorizationServer;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Http\HttpResponder;
use CakeDC\OAuth\Server\Owner\ResourceOwner;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuthServer\Config\PluginConfig;
use CakeDC\OAuthServer\Log\CakeLogger;
use CakeDC\OAuthServer\Server\ServerFactory;
use CakeDC\OAuthServer\Storage\OrmStorage;
use CakeDC\OAuthServer\View\PageCsp;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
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
     * The origin filter values and the client type each one stands for.
     *
     * @var array<string, \CakeDC\OAuth\Server\Client\ClientType>
     */
    private const ORIGINS = [
        'manual' => ClientType::Registered,
        'dynamic' => ClientType::Dynamic,
        'metadata' => ClientType::MetadataDocument,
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
            ->orderBy(['created' => 'DESC', 'id' => 'ASC'])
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
            'q' => is_string($q) ? mb_substr(trim($q), 0, 255) : '',
            'origin' => is_string($origin) && ($origin === 'all' || isset(self::ORIGINS[$origin])) ? $origin : 'all',
            'status' => in_array($status, ['active', 'revoked', 'all'], true) ? (string)$status : 'active',
        ];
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

<?php
/**
 * @var \Cake\View\View $this
 * @var list<\CakeDC\OAuth\Server\Client\Client> $clients
 * @var array{page: int, pages: int, count: int} $paging
 * @var array{q: string, origin: string, status: string} $filters
 */

use CakeDC\OAuth\Server\Client\ClientType;

$this->assign('title', h(__d('oauth_server', 'OAuth clients')));
$origin = fn(ClientType $type): string => match ($type) {
    ClientType::Registered => __d('oauth_server', 'Manual'),
    ClientType::Dynamic => __d('oauth_server', 'Self-registered'),
    ClientType::MetadataDocument => __d('oauth_server', 'Metadata document'),
};
$date = fn(?DateTimeInterface $value): string => $value === null
    ? __d('oauth_server', 'Never')
    : $value->format('Y-m-d H:i') . ' UTC';
$origins = [
    'all' => __d('oauth_server', 'All'),
    'manual' => __d('oauth_server', 'Manual'),
    'dynamic' => __d('oauth_server', 'Self-registered'),
    'metadata' => __d('oauth_server', 'Metadata document'),
];
$statuses = [
    'active' => __d('oauth_server', 'Active'),
    'revoked' => __d('oauth_server', 'Revoked'),
    'all' => __d('oauth_server', 'All'),
];
$option = fn(string $value, string $label, string $current): string => '<option value="' . h($value) . '"'
    . ($current === $value ? ' selected' : '') . '>' . h($label) . '</option>';
$short = fn(string $id): string => mb_strlen($id) > 12 ? mb_substr($id, 0, 8) . '...' : $id;
$newUrl = $this->Url->build(['_name' => 'oauth.admin.clients.add']);
$pageUrl = function (int $page) use ($filters): string {
    $query = array_filter($filters, fn(string $value): bool => $value !== '');
    if ($filters['origin'] === 'all') {
        unset($query['origin']);
    }
    if ($filters['status'] === 'active') {
        unset($query['status']);
    }
    if ($page > 1) {
        $query['page'] = $page;
    }

    return $this->Url->build(['_name' => 'oauth.admin.clients', '?' => $query]);
};
?>
<h1><?= h(__d('oauth_server', 'OAuth clients')) ?></h1>
<p class="oauth-actions">
    <a class="oauth-button" href="<?= h($newUrl) ?>"><?= h(__d('oauth_server', 'New client')) ?></a>
</p>
<form method="get" action="<?= h($this->Url->build(['_name' => 'oauth.admin.clients'])) ?>">
    <label>
        <?= h(__d('oauth_server', 'Search by name or client ID')) ?>
        <input type="text" name="q" value="<?= h($filters['q']) ?>" maxlength="2048">
    </label>
    <label>
        <?= h(__d('oauth_server', 'Origin')) ?>
        <select name="origin">
            <?php foreach ($origins as $value => $label) : ?>
                <?= $option($value, $label, $filters['origin']) ?>
            <?php endforeach; ?>
        </select>
    </label>
    <label>
        <?= h(__d('oauth_server', 'Status')) ?>
        <select name="status">
            <?php foreach ($statuses as $value => $label) : ?>
                <?= $option($value, $label, $filters['status']) ?>
            <?php endforeach; ?>
        </select>
    </label>
    <button type="submit"><?= h(__d('oauth_server', 'Filter')) ?></button>
</form>
<?php if ($clients === []) : ?>
    <p class="oauth-muted"><?= h(__d('oauth_server', 'No clients match.')) ?></p>
<?php else : ?>
    <table>
        <tr>
            <th><?= h(__d('oauth_server', 'Name')) ?></th>
            <th><?= h(__d('oauth_server', 'Origin')) ?></th>
            <th><?= h(__d('oauth_server', 'Client ID')) ?></th>
            <th><?= h(__d('oauth_server', 'Last used')) ?></th>
            <th><?= h(__d('oauth_server', 'Status')) ?></th>
            <th></th>
        </tr>
        <?php foreach ($clients as $client) : ?>
            <tr>
                <td class="client-name"><?= h($client->name) ?></td>
                <td><?= h($origin($client->type)) ?></td>
                <td>
                    <code><?= h($short($client->clientId)) ?></code><br>
                    <input type="text" readonly size="14" value="<?= h($client->clientId) ?>"
                        aria-label="<?= h(__d('oauth_server', 'Client ID')) ?>">
                </td>
                <td><?= h($date($client->lastUsedAt)) ?></td>
                <td><?= h($client->isRevoked() ? __d('oauth_server', 'Revoked') : __d('oauth_server', 'Active')) ?></td>
                <td>
                    <?php $view = $this->Url->build(['_name' => 'oauth.admin.clients.view', 'id' => $client->id]); ?>
                    <a href="<?= h($view) ?>"><?= h(__d('oauth_server', 'Open')) ?></a>
                </td>
            </tr>
        <?php endforeach; ?>
    </table>
<?php endif; ?>
<?php if ($paging['pages'] > 1) : ?>
    <p>
        <?php if ($paging['page'] > 1) : ?>
            <a href="<?= h($pageUrl($paging['page'] - 1)) ?>"><?= h(__d('oauth_server', 'Previous')) ?></a>
        <?php endif; ?>
        <span class="oauth-muted">
            <?= h(__d('oauth_server', 'Page {0} of {1}', $paging['page'], $paging['pages'])) ?>
        </span>
        <?php if ($paging['page'] < $paging['pages']) : ?>
            <a href="<?= h($pageUrl($paging['page'] + 1)) ?>"><?= h(__d('oauth_server', 'Next')) ?></a>
        <?php endif; ?>
    </p>
<?php endif; ?>

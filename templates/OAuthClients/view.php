<?php
/**
 * A client's page: its settings, how many people are connected through it, and the buttons that fit it.
 *
 * @var \Cake\View\View $this
 * @var \CakeDC\OAuth\Server\Client\Client $client
 * @var int $connectedPeople How many different people have a live token of the client.
 * @var bool $canEdit
 * @var bool $canRegenerate
 * @var bool $canRevoke
 * @var bool $canEndSessions
 * @var string|null $notice What was just done, shown once.
 */

use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientType;

$this->assign('title', h($client->name));
$origin = match ($client->type) {
    ClientType::Registered => __d('oauth_server', 'Manual'),
    ClientType::Dynamic => __d('oauth_server', 'Self-registered'),
    ClientType::MetadataDocument => __d('oauth_server', 'Metadata document'),
};
$date = fn(?DateTimeInterface $value): string => $value === null
    ? __d('oauth_server', 'Never')
    : $value->format('Y-m-d H:i') . ' UTC';
$url = fn(string $action): string => $this->Url->build([
    '_name' => 'oauth.admin.clients.' . $action,
    'id' => $client->id,
]);
?>
<h1><?= h($client->name) ?></h1>
<?php if ($notice !== null) : ?>
    <p class="oauth-notice" role="status"><?= h($notice) ?></p>
<?php endif; ?>
<p class="oauth-actions">
    <?php if ($canEdit) : ?>
        <a class="oauth-button" href="<?= h($url('edit')) ?>"><?= h(__d('oauth_server', 'Edit')) ?></a>
    <?php endif; ?>
    <?php if ($canRegenerate) : ?>
        <a class="oauth-button" href="<?= h($url('secret')) ?>">
            <?= h(__d('oauth_server', 'Regenerate the secret')) ?>
        </a>
    <?php endif; ?>
    <?php if ($canRevoke) : ?>
        <a class="oauth-button" href="<?= h($url('revoke')) ?>"><?= h(__d('oauth_server', 'Revoke')) ?></a>
    <?php endif; ?>
    <?php if ($canEndSessions) : ?>
        <a class="oauth-button" href="<?= h($url('sessions')) ?>">
            <?= h(__d('oauth_server', 'End all sessions')) ?>
        </a>
    <?php endif; ?>
    <a href="<?= h($this->Url->build(['_name' => 'oauth.admin.clients'])) ?>">
        <?= h(__d('oauth_server', 'Back to the clients')) ?>
    </a>
</p>
<?php if ($client->type === ClientType::MetadataDocument) : ?>
    <p class="oauth-muted">
        <?= h(__d(
            'oauth_server',
            'This client is described by a metadata document, so it cannot be revoked here. To block the application, '
            . 'use the cimd.allowedHosts or cimd.enabled settings. To revoke it for good, run '
            . 'bin/cake oauth client revoke.',
        )) ?>
    </p>
<?php endif; ?>
<table>
    <tr>
        <th><?= h(__d('oauth_server', 'Origin')) ?></th>
        <td><?= h($origin) ?></td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Status')) ?></th>
        <td><?= h($client->isRevoked() ? __d('oauth_server', 'Revoked') : __d('oauth_server', 'Active')) ?></td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Client ID')) ?></th>
        <td>
            <input type="text" readonly size="40" id="oauth-client-id" class="oauth-wide"
                value="<?= h($client->clientId) ?>" aria-label="<?= h(__d('oauth_server', 'Client ID')) ?>">
        </td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Type')) ?></th>
        <td>
            <?= h($client->authMethod === ClientAuthMethod::None
                ? __d('oauth_server', 'Public')
                : __d('oauth_server', 'Confidential')) ?>
        </td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Application type')) ?></th>
        <td>
            <?= h($client->applicationType === ApplicationType::Native
                ? __d('oauth_server', 'Native')
                : __d('oauth_server', 'Web')) ?>
        </td>
    </tr>
    <?php /* Text only: the client chose these URLs, so no link and no image fetched from them. */ ?>
    <?php if ($client->clientUri !== null) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Home page')) ?></th>
            <td><code id="oauth-client-uri"><?= h($client->clientUri) ?></code></td>
        </tr>
    <?php endif; ?>
    <?php if ($client->logoUri !== null) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Logo URL')) ?></th>
            <td><code id="oauth-logo-uri"><?= h($client->logoUri) ?></code></td>
        </tr>
    <?php endif; ?>
    <tr>
        <th><?= h(__d('oauth_server', 'Grant types')) ?></th>
        <td>
            <?php foreach ($client->grantTypes as $grant) : ?>
                <code><?= h($grant) ?></code>
            <?php endforeach; ?>
        </td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Redirect URIs')) ?></th>
        <td>
            <?php if ($client->redirectUris === []) : ?>
                <span class="oauth-muted"><?= h(__d('oauth_server', 'None')) ?></span>
            <?php endif; ?>
            <?php foreach ($client->redirectUris as $uri) : ?>
                <code><?= h($uri) ?></code><br>
            <?php endforeach; ?>
        </td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Scopes')) ?></th>
        <td>
            <?php if ($client->scopes === null) : ?>
                <?= h(__d('oauth_server', 'Any scope')) ?>
            <?php elseif ($client->scopes === []) : ?>
                <span class="oauth-muted"><?= h(__d('oauth_server', 'None')) ?></span>
            <?php endif; ?>
            <?php foreach ($client->scopes ?? [] as $scope) : ?>
                <code><?= h($scope) ?></code>
            <?php endforeach; ?>
        </td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'May call the introspection endpoint')) ?></th>
        <td><?= h($client->allowIntrospection ? __d('oauth_server', 'Yes') : __d('oauth_server', 'No')) ?></td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Connected people')) ?></th>
        <td id="oauth-connected-people"><?= h((string)$connectedPeople) ?></td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Created')) ?></th>
        <td><?= h($date($client->createdAt)) ?></td>
    </tr>
    <tr>
        <th><?= h(__d('oauth_server', 'Last used')) ?></th>
        <td><?= h($date($client->lastUsedAt)) ?></td>
    </tr>
    <?php if ($client->revokedAt !== null) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Revoked at')) ?></th>
            <td id="oauth-revoked-at"><?= h($date($client->revokedAt)) ?></td>
        </tr>
    <?php endif; ?>
    <?php if ($client->metadataFetchedAt !== null) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Metadata fetched')) ?></th>
            <td id="oauth-metadata-fetched-at"><?= h($date($client->metadataFetchedAt)) ?></td>
        </tr>
    <?php endif; ?>
    <?php if ($client->metadataExpiresAt !== null) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Metadata expires')) ?></th>
            <td id="oauth-metadata-expires-at"><?= h($date($client->metadataExpiresAt)) ?></td>
        </tr>
    <?php endif; ?>
    <?php if ($client->metadata !== null && $client->metadata !== []) : ?>
        <tr>
            <th><?= h(__d('oauth_server', 'Metadata')) ?></th>
            <td>
                <pre id="oauth-metadata"><?= h((string)json_encode(
                    $client->metadata,
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE,
                )) ?></pre>
            </td>
        </tr>
    <?php endif; ?>
</table>

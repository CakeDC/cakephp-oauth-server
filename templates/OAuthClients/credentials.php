<?php
/**
 * A client's credentials, shown once.
 *
 * @var \Cake\View\View $this
 * @var \CakeDC\OAuth\Server\Client\Client|null $client The client; null when its credentials were already shown, or
 *   when it was revoked or removed since.
 * @var string|null $secret Its secret, shown this once; null for a public client.
 * @var bool $regenerated Whether the secret was just regenerated; false when the client was just created.
 * @var bool $clientGone Whether the credentials were for a client that has been revoked or removed since.
 * @var array{issuer: string, authorization: string, token: string, metadata: string} $endpoints What an integrator
 *   needs besides the credentials.
 */

use CakeDC\OAuthServer\View\QuotedName;

$this->assign('title', h(__d('oauth_server', 'Client credentials')));
$listUrl = $this->Url->build(['_name' => 'oauth.admin.clients']);
$urls = [
    'issuer' => __d('oauth_server', 'Issuer'),
    'authorization' => __d('oauth_server', 'Authorization endpoint'),
    'token' => __d('oauth_server', 'Token endpoint'),
    'metadata' => __d('oauth_server', 'Server metadata'),
];
$clientGone ??= false;
$regenerated ??= false;
?>
<h1><?= h(__d('oauth_server', 'Client credentials')) ?></h1>
<?php if ($client === null && $clientGone) : ?>
    <p>
        <?= h(__d('oauth_server', 'This client was revoked or no longer exists, so its credentials are not shown.')) ?>
    </p>
    <p><a href="<?= h($listUrl) ?>"><?= h(__d('oauth_server', 'Back to the clients')) ?></a></p>
<?php elseif ($client === null) : ?>
    <p><?= h(__d('oauth_server', 'These credentials were already shown, and a secret is shown only once.')) ?></p>
    <p><a href="<?= h($listUrl) ?>"><?= h(__d('oauth_server', 'Back to the clients')) ?></a></p>
<?php else : ?>
    <p>
        <?= QuotedName::html(
            $regenerated
                ? __d(
                    'oauth_server',
                    'The client {0} has a new secret. Give it to whoever sets up the application.',
                    QuotedName::PLACEHOLDER,
                )
                : __d(
                    'oauth_server',
                    'The client {0} is ready. Give these details to whoever sets up the application.',
                    QuotedName::PLACEHOLDER,
                ),
            $client->name,
        ) ?>
    </p>
    <?php if ($secret !== null) : ?>
        <p class="oauth-warning"><?= h(__d('oauth_server', 'Copy the secret now: it will not be shown again.')) ?></p>
    <?php else : ?>
        <p class="oauth-muted">
            <?= h(__d('oauth_server', 'A public client has no secret: it proves itself with PKCE.')) ?>
        </p>
    <?php endif; ?>
    <table>
        <tr>
            <th><?= h(__d('oauth_server', 'Client ID')) ?></th>
            <td>
                <input type="text" readonly size="40" class="oauth-wide" value="<?= h($client->clientId) ?>"
                    aria-label="<?= h(__d('oauth_server', 'Client ID')) ?>">
            </td>
        </tr>
        <?php if ($secret !== null) : ?>
            <tr>
                <th><?= h(__d('oauth_server', 'Client secret')) ?></th>
                <td>
                    <input type="text" readonly size="40" class="oauth-wide" value="<?= h($secret) ?>"
                        aria-label="<?= h(__d('oauth_server', 'Client secret')) ?>">
                </td>
            </tr>
        <?php endif; ?>
        <?php foreach ($urls as $key => $label) : ?>
            <tr>
                <th><?= h($label) ?></th>
                <td><code><?= h($endpoints[$key]) ?></code></td>
            </tr>
        <?php endforeach; ?>
    </table>
    <p>
        <?php $viewUrl = $this->Url->build(['_name' => 'oauth.admin.clients.view', 'id' => $client->id]); ?>
        <a href="<?= h($viewUrl) ?>"><?= h(__d('oauth_server', 'Open the client')) ?></a>
        <a href="<?= h($listUrl) ?>"><?= h(__d('oauth_server', 'Back to the clients')) ?></a>
    </p>
<?php endif; ?>

<?php
/**
 * Asks before a change that cannot be taken back: regenerating a client's secret, revoking a client, or ending every
 * session of a metadata document client. It says what will happen and has the form that does it.
 *
 * @var \Cake\View\View $this
 * @var \CakeDC\OAuth\Server\Client\Client $client
 * @var string $operation `secret`, `revoke` or `sessions`: the action the form posts to.
 * @var int $connectedPeople How many different people have a live token of the client.
 */

use CakeDC\OAuthServer\View\QuotedName;

// The title holds no markup, so the name is plain text there. In the heading it is quoted: a self-registered or
// metadata document client chose it.
$texts = match ($operation) {
    'secret' => [
        'title' => __d('oauth_server', 'Regenerate the secret of {0}', $client->name),
        'heading' => QuotedName::html(
            __d('oauth_server', 'Regenerate the secret of {0}', QuotedName::PLACEHOLDER),
            $client->name,
        ),
        'what' => [
            __d(
                'oauth_server',
                'A new secret replaces the current one. The current secret stops working at once: the application '
                . 'cannot get new tokens until it is set up with the new secret.',
            ),
            __d('oauth_server', 'Tokens already issued stay valid until they expire.'),
            __d('oauth_server', 'The new secret is shown once, on the next page.'),
        ],
        'button' => __d('oauth_server', 'Regenerate the secret'),
        'people' => false,
    ],
    'revoke' => [
        'title' => __d('oauth_server', 'Revoke {0}', $client->name),
        'heading' => QuotedName::html(
            __d('oauth_server', 'Revoke {0}', QuotedName::PLACEHOLDER),
            $client->name,
        ),
        'what' => [
            __d(
                'oauth_server',
                'Revoking is permanent: the client can never connect again, and this cannot be undone.',
            ),
            __d(
                'oauth_server',
                'Every token of the client ends now, so everyone connected through it loses access.',
            ),
        ],
        'button' => __d('oauth_server', 'Revoke the client'),
        'people' => true,
    ],
    'sessions' => [
        'title' => __d('oauth_server', 'End all sessions of {0}', $client->name),
        'heading' => QuotedName::html(
            __d('oauth_server', 'End all sessions of {0}', QuotedName::PLACEHOLDER),
            $client->name,
        ),
        'what' => [
            __d(
                'oauth_server',
                'Every token of the application is revoked now, so everyone connected through it has to connect again.',
            ),
            __d(
                'oauth_server',
                'The application can still connect: this does not block it. To block it, use the cimd.allowedHosts '
                . 'or cimd.enabled settings. To revoke it for good, run bin/cake oauth client revoke.',
            ),
        ],
        'button' => __d('oauth_server', 'End all sessions'),
        'people' => true,
    ],
};
$this->assign('title', h($texts['title']));
?>
<h1><?= $texts['heading'] ?></h1>
<p class="oauth-muted">
    <?= h(__d('oauth_server', 'Client ID')) ?> <code><?= h($client->clientId) ?></code>
</p>
<?php foreach ($texts['what'] as $what) : ?>
    <p><?= h($what) ?></p>
<?php endforeach; ?>
<?php if ($texts['people']) : ?>
    <p>
        <?= h(__d('oauth_server', 'Connected people')) ?>:
        <strong id="oauth-connected-people"><?= h((string)$connectedPeople) ?></strong>
    </p>
<?php endif; ?>
<?= $this->Form->create(null, ['url' => ['_name' => 'oauth.admin.clients.' . $operation, 'id' => $client->id]]) ?>
<p>
    <button type="submit"><?= h($texts['button']) ?></button>
    <a href="<?= h($this->Url->build(['_name' => 'oauth.admin.clients.view', 'id' => $client->id])) ?>">
        <?= h(__d('oauth_server', 'Cancel')) ?>
    </a>
</p>
<?= $this->Form->end() ?>

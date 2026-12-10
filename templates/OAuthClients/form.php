<?php
/**
 * The form of a client registered by hand: the new client form, where the kind is a choice, and the edit form, where
 * it is shown as text.
 *
 * @var \Cake\View\View $this
 * @var string $formTitle The page title and heading.
 * @var array<string, mixed> $formAction The route the form posts to.
 * @var string $submitLabel The label of the button that saves.
 * @var bool $chooseKind Whether the kind is a choice; otherwise it is shown as text.
 * @var array{name: string, kind: string, redirect_uris: list<string>, scopes_mode: string, scopes: list<string>, introspection: bool} $values
 * @var array<string, string> $errors Messages by field: `form` (the top of the form), `name`, `kind`, `redirect_uris`
 *   (the list), `redirect_uris.N` (the Nth input, from 0), `scopes`, `introspection`.
 * @var int $uriRows How many redirect URI inputs to show.
 * @var bool $canAddUri Whether to offer "Add another URI".
 * @var array<string, string> $scopeChoices The configured scopes: name => description.
 * @var list<string> $removedScopes Stored scopes that are not configured any more (the edit form); saving drops them.
 * @var string|null $clientName The name of the client on the edit form, quoted in the heading; null on the new
 *   client form.
 */

use CakeDC\OAuthServer\View\QuotedName;

$this->assign('title', h($formTitle));
$kinds = [
    'web' => [
        __d('oauth_server', 'Web application with a server'),
        __d('oauth_server', 'Gets a secret, and signs people in with the authorization code and refresh token grants.'),
    ],
    'browser' => [
        __d('oauth_server', 'Browser application'),
        __d('oauth_server', 'A single-page application: no secret, it uses PKCE.'),
    ],
    'native' => [
        __d('oauth_server', 'Mobile or desktop application'),
        __d(
            'oauth_server',
            'No secret, it uses PKCE. Its redirect URIs may use loopback http addresses and private-use schemes.',
        ),
    ],
    'service' => [
        __d('oauth_server', 'Service without a user'),
        __d(
            'oauth_server',
            'Gets a secret and uses the client credentials grant only, without redirect URIs. It also needs the '
            . 'OAuthServer.userProvider.forClient setting, described in docs/users.md of the plugin.',
        ),
    ],
];
$kind = $kinds[$values['kind']] ?? null;
$showUris = $chooseKind || $values['kind'] !== 'service';
$showIntrospection = $chooseKind || in_array($values['kind'], ['web', 'service'], true);
// The message of a field, next to it, and the attributes that tie the field to it: HTML, escaped here.
$error = fn(string $field, string $id): string => isset($errors[$field])
    ? '<span class="oauth-warning oauth-field-error" id="' . h($id . '-error') . '">' . h($errors[$field]) . '</span>'
    : '';
$describedBy = fn(string $field, string $id): string => isset($errors[$field])
    ? ' aria-describedby="' . h($id . '-error') . '" aria-invalid="true"'
    : '';
$removedScopes ??= [];
$clientName ??= null;
// The title holds no markup; the heading quotes the client's name, as every admin page does inside a sentence.
$heading = $clientName === null
    ? h($formTitle)
    : QuotedName::html(__d('oauth_server', 'Edit {0}', QuotedName::PLACEHOLDER), $clientName);
$checked = fn(bool $on): string => $on ? ' checked' : '';
?>
<h1><?= $heading ?></h1>
<?= $this->Form->create(null, ['url' => $formAction]) ?>
<?php if (isset($errors['form'])) : ?>
    <p class="oauth-warning" id="oauth-form-error"><?= h($errors['form']) ?></p>
<?php endif; ?>
<p>
    <label for="oauth-name"><?= h(__d('oauth_server', 'Name')) ?></label>
    <input type="text" id="oauth-name" name="name" size="50" value="<?= h($values['name']) ?>"
        <?= $describedBy('name', 'oauth-name') ?>>
    <?= $error('name', 'oauth-name') ?>
</p>
<?php if ($chooseKind) : ?>
    <fieldset id="oauth-kind"<?= $describedBy('kind', 'oauth-kind') ?>>
        <legend><?= h(__d('oauth_server', 'Kind of application')) ?></legend>
        <?php foreach ($kinds as $value => [$label, $hint]) : ?>
            <label>
                <input type="radio" name="kind" value="<?= h($value) ?>"<?= $checked($values['kind'] === $value) ?>>
                <?= h($label) ?><br>
                <span class="oauth-muted"><?= h($hint) ?></span>
            </label>
        <?php endforeach; ?>
        <?= $error('kind', 'oauth-kind') ?>
    </fieldset>
<?php else : ?>
    <p>
        <?= h(__d('oauth_server', 'Kind of application')) ?>:
        <strong><?= h($kind[0] ?? $values['kind']) ?></strong><br>
        <span class="oauth-muted"><?= h($kind[1] ?? '') ?></span>
    </p>
<?php endif; ?>
<fieldset id="oauth-scopes"<?= $describedBy('scopes', 'oauth-scopes') ?>>
    <legend><?= h(__d('oauth_server', 'Scopes')) ?></legend>
    <label>
        <input type="radio" name="scopes_mode" value="any"<?= $checked($values['scopes_mode'] !== 'some') ?>>
        <?= h(__d('oauth_server', 'Any scope')) ?>
    </label>
    <label>
        <input type="radio" name="scopes_mode" value="some"<?= $checked($values['scopes_mode'] === 'some') ?>>
        <?= h(__d('oauth_server', 'Only the scopes chosen here:')) ?>
    </label>
    <?php foreach ($scopeChoices as $scope => $description) : ?>
        <label>
            <input type="checkbox" name="scopes[]" value="<?= h($scope) ?>"
                <?= $checked(in_array($scope, $values['scopes'], true)) ?>>
            <code><?= h($scope) ?></code> <span class="oauth-muted"><?= h($description) ?></span>
        </label>
    <?php endforeach; ?>
    <?php if ($removedScopes !== []) : ?>
        <p class="oauth-warning" id="oauth-removed-scopes">
            <?= h(__d('oauth_server', 'These scopes of the client are not configured any more:')) ?>
            <?php foreach ($removedScopes as $scope) : ?>
                <code><?= h($scope) ?></code>
            <?php endforeach; ?>
            <?= h(__d('oauth_server', 'Saving removes them.')) ?>
        </p>
    <?php endif; ?>
    <?= $error('scopes', 'oauth-scopes') ?>
</fieldset>
<?php if ($showIntrospection) : ?>
    <p>
        <input type="checkbox" id="oauth-introspection" name="introspection" value="1"
            <?= $checked($values['introspection']) ?><?= $describedBy('introspection', 'oauth-introspection') ?>>
        <label for="oauth-introspection"><?= h(__d('oauth_server', 'May call the introspection endpoint')) ?></label>
        <?php if ($chooseKind) : ?>
            <br><span class="oauth-muted">
                <?= h(__d('oauth_server', 'Only for a web application with a server or a service without a user.')) ?>
            </span>
        <?php endif; ?>
        <?= $error('introspection', 'oauth-introspection') ?>
    </p>
<?php endif; ?>
<?php if ($showUris) : ?>
    <fieldset id="oauth-redirect-uris"<?= $describedBy('redirect_uris', 'oauth-redirect-uris') ?>>
        <legend><?= h(__d('oauth_server', 'Redirect URIs')) ?></legend>
        <p class="oauth-muted">
            <?= h(__d(
                'oauth_server',
                'Where people are sent back after they answer. Empty a field to remove its URI.',
            )) ?>
            <?php if ($chooseKind) : ?>
                <?= h(__d('oauth_server', 'A service without a user has none.')) ?>
            <?php endif; ?>
        </p>
        <?php for ($row = 0; $row < $uriRows; $row++) : ?>
            <?php $id = 'oauth-redirect-uri-' . $row; ?>
            <p>
                <input type="text" id="<?= h($id) ?>" name="redirect_uris[]" size="50"
                    value="<?= h($values['redirect_uris'][$row] ?? '') ?>"
                    aria-label="<?= h(__d('oauth_server', 'Redirect URI {0}', $row + 1)) ?>"
                    <?= $describedBy('redirect_uris.' . $row, $id) ?>>
                <?= $error('redirect_uris.' . $row, $id) ?>
            </p>
        <?php endfor; ?>
        <?= $error('redirect_uris', 'oauth-redirect-uris') ?>
    </fieldset>
<?php endif; ?>
<p>
    <?php /* The button that saves comes first, so the Enter key saves. */ ?>
    <button type="submit"><?= h($submitLabel) ?></button>
    <?php if ($showUris && $canAddUri) : ?>
        <button type="submit" name="more" value="1" class="oauth-secondary">
            <?= h(__d('oauth_server', 'Add another URI')) ?>
        </button>
    <?php endif; ?>
    <a href="<?= h($this->Url->build(['_name' => 'oauth.admin.clients'])) ?>">
        <?= h(__d('oauth_server', 'Cancel')) ?>
    </a>
</p>
<?= $this->Form->end() ?>

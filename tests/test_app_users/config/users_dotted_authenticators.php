<?php
declare(strict_types=1);

// The example the docs of cakephp-mcp used to give: a dotted key replaces the whole list of authenticators.
return [
    'Auth.Authenticators' => [
        'OAuthServerToken' => [
            'className' => 'CakeDC/OAuthServer.OAuthServerToken',
            'skipTwoFactorVerify' => true,
            'resourceMetadataUrl' => 'http://localhost/.well-known/oauth-protected-resource/api',
        ],
    ],
];

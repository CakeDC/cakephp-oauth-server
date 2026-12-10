<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\View;

use CakeDC\OAuth\Server\Http\HttpResponder;
use CakeDC\OAuthServer\Config\PluginConfig;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\StreamFactory;

/**
 * The Content-Security-Policy of the consent, error, connections and client admin pages when they render in the
 * application's layout.
 *
 * @internal Used by the plugin's controllers (OAuthController and OAuthClientsController); not part of the public API.
 */
final class PageCsp
{
    private const CORE_STYLE_SRC = "style-src 'unsafe-inline'";

    /**
     * The Content-Security-Policy the consent and error pages, or the connections page, need with their configured
     * layout (see forLayout()).
     *
     * @param bool $connections True for the connections page, false for the consent and error pages.
     * @return string|null
     */
    public static function forPage(bool $connections = false): ?string
    {
        $config = PluginConfig::fromConfigure();

        return self::forLayout($connections ? $config->connectionsLayout() : $config->consentLayout());
    }

    /**
     * The Content-Security-Policy a page needs when its layout is the application's, or null when the
     * page uses the plugin's own layout or none (the core's policy is then right as it is).
     *
     * The core sets the policy `default-src 'none'; style-src 'unsafe-inline'; ...` on every page. An
     * application layout normally links stylesheets, images and fonts of the same origin, so this adds
     * `style-src 'self'`, `img-src 'self' data:` and `font-src 'self'`. It never touches `script-src`
     * (layout scripts do not run), `frame-ancestors` or `base-uri`. The pages' controllers apply the
     * result with `withHeader('Content-Security-Policy', ...)`.
     *
     * @param string|false|null $layout A layout setting: an application layout, false for none, null for the
     *   plugin's.
     * @return string|null
     */
    public static function forLayout(string|false|null $layout): ?string
    {
        if (!is_string($layout)) {
            return null;
        }
        $core = (new HttpResponder(new ResponseFactory(), new StreamFactory()))
            ->page('')
            ->getHeaderLine('Content-Security-Policy');
        if (!str_contains($core, self::CORE_STYLE_SRC)) {
            // The core's policy changed shape: keep it rather than guess.
            return null;
        }

        return str_replace(
            self::CORE_STYLE_SRC,
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'",
            $core,
        );
    }
}

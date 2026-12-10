<?php
declare(strict_types=1);

namespace CakeDC\OAuthServer\Controller;

use Cake\Http\Exception\ServiceUnavailableException;
use CakeDC\OAuthServer\Log\CakeLogger;
use Throwable;

/**
 * What the plugin's controllers do while the `OAuthServer` configuration is invalid: the reason goes to the `oauth`
 * log, and a page answers 503 through the application's error page. The rest of the application is not affected.
 *
 * @internal Shared by the plugin's controllers; not part of the public API.
 */
trait ServerUnavailableTrait
{
    /**
     * Logs why the server could not be built for this request.
     *
     * @param \Throwable $error Why the server could not be built.
     * @return void
     */
    private function logUnavailable(Throwable $error): void
    {
        (new CakeLogger())->error(
            'The OAuth endpoint {path} is unavailable: the OAuth server configuration is invalid. {message}',
            [
                'path' => $this->request->getUri()->getPath(),
                'message' => $error->getMessage(),
                'exception' => $error,
            ],
        );
    }

    /**
     * The exception a page raises while the server cannot be built: 503, with a message for the person.
     *
     * @return \Cake\Http\Exception\ServiceUnavailableException
     */
    private function unavailablePage(): ServiceUnavailableException
    {
        return new ServiceUnavailableException(
            __d('oauth_server', 'The authorization service is not available right now. Try again later.'),
        );
    }
}

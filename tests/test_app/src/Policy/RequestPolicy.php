<?php
declare(strict_types=1);

namespace TestApp\Policy;

use Authorization\IdentityInterface;
use Authorization\Policy\RequestPolicyInterface;
use Authorization\Policy\ResultInterface;
use Cake\Http\ServerRequest;

/**
 * The test application's rule for the client admin pages: it lets everyone through, the one misconfiguration
 * `OAuthServer.admin.canManage` has to stop, so the tests see what that setting alone decides.
 */
class RequestPolicy implements RequestPolicyInterface
{
    /**
     * @param \Authorization\IdentityInterface|null $identity The identity, if any.
     * @param \Cake\Http\ServerRequest $request The request.
     * @return \Authorization\Policy\ResultInterface|bool
     */
    public function canAccess(?IdentityInterface $identity, ServerRequest $request): bool|ResultInterface
    {
        return true;
    }
}

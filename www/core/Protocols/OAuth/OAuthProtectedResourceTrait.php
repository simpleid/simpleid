<?php 
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2026-2027
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public
 * License along with this program; if not, write to the Free
 * Software Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 * 
 */

namespace SimpleID\Protocols\OAuth;

use Psr\Log\LogLevel;
use SimpleID\Module;
use SimpleID\ModuleManager;

/**
 * Trait containing various convenience functions to {@link OAuthManager}
 * and its methods for modules which implements OAuth protected resource
 * endpoints.
 * 
 * Classes using this trait should call {@link initOAuth()} early on
 * in its lifecycle to detect and populate any OAuth access tokens.
 *
 */
trait OAuthProtectedResourceTrait {

    /**
     * @var ?OAuthManager the OAuth manager
     */
    protected $oauth = null;

    /**
     * Initialises the OAuth manager and authenticates the OAuth access token
     * included in the request.
     *
     * @param bool $include_request_body if true, also detects access tokens
     * from the request body
     * @return void
     */
    public function initOAuth($include_request_body = false) {
        $this->oauth = OAuthManager::instance();
        $this->oauth->initAccessToken($include_request_body);
    }

    /**
     * Returns the current access token.
     *
     * This is a shortcut for {@link SimpleID\Protocols\OAuth\OAuthManager::getAccessToken()}.
     *
     * @return AccessToken the access token
     */
    protected function getAccessToken() {
        return $this->oauth->getAccessToken();
    }

    /**
     * Returns the authorisation associated with the current access token.
     *
     * This is a shortcut for {@link SimpleID\Protocols\OAuth\OAuthManager::getAuthorization()}.
     *
     * @return Authorization|null the authorisation
     */
    protected function getAuthorization() {
        if (!$this->oauth->getAccessToken()) return null;
        return $this->oauth->getAccessToken()->getAuthorization();
    }

    /**
     * Returns the owner of the authorisation associated with the current
     * access token.
     *
     * This is a shortcut for {@link SimpleID\Protocols\OAuth\Authorization::getOwner()}.
     *
     * @return \SimpleID\Store\Storable|null the owner
     */
    protected function getTokenOwner() {
        if (!$this->oauth->getAccessToken()) return null;
        return $this->oauth->getAccessToken()->getAuthorization()->getOwner();
    }

    /**
     * Returns the client of the authorisation associated with the current
     * access token.
     *
     * This is a shortcut for {@link SimpleID\Protocols\OAuth\Authorization::getClient()}.
     *
     * @return \SimpleID\Store\Storable|null the client
     */
    protected function getTokenClient() {
        if (!$this->oauth->getAccessToken()) return null;
        return $this->oauth->getAccessToken()->getAuthorization()->getClient();
    }

    /**
     * Returns whether the current access token is authorised under the
     * specified scope.
     *
     * This is a shortcut for {@link SimpleID\Protocols\OAuth\OAuthManager::isTokenAuthorized()}.
     *
     * @param array<string>|string $scope the scope
     * @param string &$error the error code returned if the access token
     * is not authorised
     * @return bool true if the access token is authorised
     */
    protected function isTokenAuthorized($scope, &$error = null) {
        return $this->oauth->isTokenAuthorized($scope, $error);
    }

    /**
     * Sends an OAuth unauthorised response with a WWW-Authenticate header.
     *
     * @param string $error the error code
     * @param string $error_description human readable error information
     * @param array<string, string> $additional any additional data to be sent with the error
     * message
     * @param string $format the format of the error message
     * @param int $status the HTTP status to send
     * @param ?callable(string): void $render_func function to render HTML
     * @return void
     */
    protected function renderUnauthorizedError($error, $error_description = NULL, $additional = [], $format = 'html', $status = 401, ?callable $render_func = null) {
        $f3 = \Base::instance();
        $f3->status($status);

        if ($error) {
            $header = 'WWW-Authenticate: Bearer ';
            $header .= 'realm="' . addcslashes($f3->get('REALM'), '"') . '", ';
            $header .= 'error="' . addcslashes($error, '"') . '"';
            if ($error_description != NULL) $header .= ', error_description="' . addcslashes($error_description, '"') . '"';
            foreach ($additional as $param => $value) {
                $header .= ', ' . $param . '="' . addcslashes($value, '"') . '"';
            }
            
            header($header);
        }

        switch ($format) {
            case 'json':
                $result = array_merge($additional, [ 'error' => $error ]);
                if ($error_description) $result['error_description'] = $error_description;
                header('Content-Type: application/json');
                print json_encode($result);
                break;
            case 'html':
            default:
                if ($render_func != null) {
                    $render_func($error_description);
                } else {
                    print $error_description;
                }
                break;
        }
        exit;
    }
}


?>

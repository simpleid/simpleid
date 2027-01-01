<?php 
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2014-2027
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

use SimpleID\Module;

/**
 * Base class for SimpleID modules providing access to resources protected
 * by OAuth.
 *
 * This class contains various convenience functions to {@link OAuthManager}
 * and its methods.
 */
class OAuthProtectedResourceModule extends Module {

    use OAuthProtectedResourceTrait;

    /**
     * @var bool whether to detect access tokens from the request body
     */
    protected $oauth_include_request_body = false;

    /**
     * FatFree Framework event handler.
     *
     * This event handler initialises the user system.  It starts the PHP session
     * and loads data for the currently logged-in user, if any.
     *
     * @return void
     */
    public function beforeroute() {
        $this->initOAuth($this->oauth_include_request_body);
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
     * @return void
     */
    protected function unauthorizedError($error, $error_description = NULL, $additional = [], $format = 'html', $status = 401) {
        $render_func = function($error_description) use ($status): void {
            $this->fatalError($error_description, $status);
        };
        $this->renderUnauthorizedError($error, $error_description, $additional, $format, $status, $render_func);
    }
}


?>

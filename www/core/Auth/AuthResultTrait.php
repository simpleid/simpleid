<?php
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2024-2026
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

namespace SimpleID\Auth;

use SimpleID\Models\User;

/**
 * A utility trait providing base functionality to implement
 * {@link AuthResultInterface}
 * 
 */
trait AuthResultTrait {
    /** @var User|null */
    protected $user = null;

    /** @var int */
    protected $auth_level = AuthManager::AUTH_LEVEL_SESSION;

    /** @var array<string> */
    protected $auth_module_names = [];

    /** @var array<string|int> */
    protected $acr = [];

    /**
     * Returns the authenticated user
     * 
     * @return ?User the user
     */
    public function getUser(): ?User {
        return $this->user;
    }

    /**
     * Initialises the authentication level.
     * 
     * As authentication may be a multi-step process, there may be an existing
     * authentication level that needs to be initialised pending the final
     * result.
     * 
     * This method differs from {@link setAuthLevel()} in that it does not
     * perform a comparison against the existing authentication level.
     * 
     * @param int $auth_level the initial authentication level
     * @return void
     */
    protected function initAuthLevel($auth_level) {
        $this->auth_level = $auth_level;
    }

    /**
     * Sets the authentication level.
     * 
     * If the authentication level specified in the parameter is less
     * than the level set by previous listeners to this event, it
     * is ignored.
     * 
     * @param int $auth_level the authentication level
     * @return void
     */
    public function setAuthLevel($auth_level) {
        $this->auth_level = max($auth_level, $this->auth_level);
    }

    /**
     * Returns the level of authentication achieved in this
     * session
     * 
     * @see AuthResultInterface::getAuthLevel()
     */
    public function getAuthLevel(): int {
        return $this->auth_level;
    }

    /**
     * Returns the authentication context class references in relation
     * to the current authentication session.
     *
     * @see AuthResultInterface::getACR()
     */
    public function getACR(): array {
        return $this->acr;
    }

    /**
     * Initialises the list of modules that authenticated the user.
     * 
     * As authentication may be a multi-step process, there may be an existing
     * list of authentication modules processing the request before the final
     * result is known.
     * 
     * @param array<string> $auth_module_names the list of modules
     * @return void
     */
    protected function initAuthModuleNames(array $auth_module_names) {
        $this->auth_module_names = $auth_module_names;
    }

    /**
     * Returns the name of the modules that authenticated the user.
     * 
     * @return array<string> the name of the modules
     */
    public function getAuthModuleNames(): array {
        return array_unique($this->auth_module_names);
    }
}

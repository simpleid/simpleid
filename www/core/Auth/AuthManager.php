<?php
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2014-2026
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

use \Base;
use \Prefab;
use Psr\Log\LogLevel;
use SimpleID\ModuleManager;
use SimpleID\Store\StoreManager;
use SimpleID\Crypt\Random;
use SimpleID\Crypt\OpaqueIdentifier;
use SimpleID\Util\Dumpable;
use SimpleID\Util\Forms\FormState;

/**
 * The authentication manager.
 *
 * This simpleton class is responsible for managing the user's
 * authentication session with SimpleID.
 *
 * ## Key concepts
 *
 * The authentication system involves the following key concepts:
 *
 * - **Authentication level.** This is the highest level of user interaction
 *   used to authenticate the user in the current session.  The higher
 *   the authentication level, the more user interaction is required.
 * - **Authentication scheme.** A SimpleID module that implements a way
 *   for a user to authenticate by checking credentials presented against
 *   some data store.
 * - **Authentication mode.** The type of user interaction required for
 *   authentication.
 *
 * ## Process
 *
 * The authentication process works as follows:
 *
 * 1. The PHP session is initialised
 * 2. The session variables are checked for authentication information.
 *    If the information does not exist, the user is not logged in.
 * 3. Invokes each authentication scheme module to see if the user
 *    can be logged in using credentials already stored in the browser
 *    (e.g. cookie, SSL certificate).  Otherwise the user is not
 *    logged in.
 * 4. The user may attempt to log in using the routes presented by
 *    the {@link AuthModule}.
 * 
 * @phpstan-type _AuthInfo array{uid: string, level: int, modules: array<string>, time: int, acr?: array<int|string>}
 * @phpstan-type _SessionServerData array{psid: string, uaid: string, renewed_time: int}
 */
class AuthManager extends Prefab implements Dumpable {
    const AUTH_LEVEL_SESSION = 0;
    /**
     * Constant denoting a non-interactive authentication level providing
     * limited access to selected scopes.  Examples include OAuth tokens
     * and app passwords.
     */
    const AUTH_LEVEL_TOKEN = 1;
    /**
     * Constant denoting a non-interactive authentication level providing
     * full access.  Examples include certificate-based authentication
     * schemes and "remember me" cookies set after a successful authentication
     * at a higher level
     */
    const AUTH_LEVEL_NON_INTERACTIVE = 2;
    /**
     * Constant denoting an interactive authentication level with one
     * credential successfully provided by the user or an external service.
     * Examples include password authentication and federated authentication.
     */
    const AUTH_LEVEL_CREDENTIALS = 3;
    /**
     * Constant denoting an interactive authentication level with one
     * credential successfully provided by the user in the same browser
     * session.  This is typically required for sensitive ("sudo") operations.
     */
    const AUTH_LEVEL_REENTER_CREDENTIALS = 4;
    /**
     * Constant denoting an interactive authentication level with at least
     * one physical factor provided and verified.  Examples include
     * two factor authentication (where one factor is a physical factor)
     * or passkey-based authentication
     */
    const AUTH_LEVEL_VERIFIED = 5;

    /**
     * Constant denoting an interactive prompt to enter a user identification.
     * Example of this include:
     * 
     * - entering a user name or email
     * - selecting the network for federated login
     * - selecting an account from a list of previously saved account
     */
    const MODE_IDENTIFY_USER = 0;
    /**
     * Constant denoting an interactive prompt to enter a credential.
     */
    const MODE_CREDENTIALS = self::AUTH_LEVEL_CREDENTIALS;
    /**
     * Constant denoting an interactive prompt to reenter a credential.
     * This is typically required for sensitive ("sudo") operations.
     */
    const MODE_REENTER_CREDENTIALS = self::AUTH_LEVEL_REENTER_CREDENTIALS;
    /**
     * Constant denoting an interactive prompt for an additional physical
     * factor
     */
    const MODE_VERIFY = self::AUTH_LEVEL_VERIFIED;

    /**
     * Time to rotate the PHP session cookie
     */
    protected const SESSION_COOKIE_ROTATE_TIME = SIMPLEID_USER_PRESENT_EXPIRES_IN;

    /**
     * Maximum idle time before PHP session is removed
     */
    protected const IDLE_SESSION_EXPIRES_IN = SIMPLEID_SHORT_TOKEN_EXPIRES_IN;

    /**
     * Time to rotate the server login data
     */
    protected const SERVER_DATA_ROTATE_TIME = self::IDLE_SESSION_EXPIRES_IN / 2;

    /** The item type for StoreManager for storing server-side session data */
    const SESSION_SERVER_DATA_ITEM_TYPE = 'login';

    /** @var string|null */
    static private $cookie_prefix = null;

    /** @var bool */
    protected bool $session_open = true;

    /** @var Base */
    protected $f3;

    /** @var StoreManager */
    protected $store;

    /** @var \Psr\Log\LoggerInterface */
    protected $logger;

    /** @var ModuleManager */
    protected $mgr;

    /** 
     * Authentication information for the current session, usually loaded
     * from a session variable.
     * 
     * @var _AuthInfo|array{}
     */
    private array $auth_info = [];

    /** @var ?string */
    private ?string $psid = null;

    /** @var string|null */
    private $ua_login_state = null;

    public function __construct() {
        $this->f3 = Base::instance();
        $this->store = StoreManager::instance();
        $this->logger = $this->f3->get('logger');
        $this->mgr = ModuleManager::instance();
    }

    /**
     * Initialises the PHP session system.
     * 
     * @return void
     */
    public function initSession() {
        $this->logger->log(LogLevel::DEBUG, 'SimpleID\Auth\AuthManager->initSession');

        if (session_id() == '') {
            $time = time();

            // 1. Set up PHP session system and session cookie, containin the user agent session ID (uasid)
            // session_name() has to be called before session_set_cookie_params()
            session_name($this->getCookieName('uasid'));
            session_start();
            $this->f3->sync('SESSION');

            // 2. Remove idle sessions and update last_active
            if ($this->f3->exists('SESSION.last_active') && ($this->f3->get('SESSION.last_active') < $time - self::IDLE_SESSION_EXPIRES_IN)) {
                // Stale session or lost cookie, reset everything
                $this->resetSession(false);
                session_start();
                $this->f3->sync('SESSION');
            }
            $this->f3->set('SESSION.last_active', $time);

            // 3. Assign the persistent session ID (psid)
            $this->assignPersistentSessionID();

            // 4. Refresh PHP session cookie
            if (!$this->f3->exists('SESSION.uasid_time')) {
                $this->f3->set('SESSION.uasid_time', $time);
            } elseif ($this->f3->get('SESSION.uasid_time') < $time - self::SESSION_COOKIE_ROTATE_TIME) {
                $this->refreshSession();
            }
        }
    }

    /**
     * Refreshes the current session by regenerating the PHP session ID.
     * 
     * Note that the persistent session ID (which is stored as a session variable
     * and is never sent to the user agent) carries across to the new PHP session.
     * 
     * @return void
     */
    public function refreshSession() {
        if (!$this->session_open) throw new \LogicException('Session variables are closed for further modification');
        session_regenerate_id(true);
        $this->f3->set('SESSION.uasid_time', time());
    }

    /**
     * Resets the PHP session system by removing all session variables, removing the
     * session cookie, and resetting the user agent login state.
     * 
     * @param bool $remove_session_cookie whether to remove the session cookie - set
     * to false if a new session is to be created in the same request
     * @return void
     */
    public function resetSession(bool $remove_session_cookie = true) {
        if ($this->f3->exists('SESSION.auth.uid')) {
            $this->store->delete(self::SESSION_SERVER_DATA_ITEM_TYPE, $this->f3->get('SESSION.auth.uid'));
        }

        session_unset();            // Clears $_SESSION
        $this->f3->sync('SESSION'); // Removes $_SESSION from F3 hive
        session_destroy();
        session_write_close();

        // We don't use f3->clear->COOKIE, as this only sets the expiry date to the end of the
        // current session. Instead we set $ttl to be negative, to ensure the cookie is actually expired.
        if ($remove_session_cookie) $this->f3->set('COOKIE.' . session_name(), '', -SIMPLEID_SHORT_TOKEN_EXPIRES_IN);

        $this->assignUALoginState(true);
    }

    /**
     * Initialises the user system.  Loads data for the currently logged-in user,
     * if any.
     *
     * If there is no logged in user and $allow_non_interactive is set to true, the system
     * queries the authentication scheme modules to determine whether a user can
     * be logged in with non-interactive authentication
     * 
     * `$write_session_data` determines whether the session lock is released once
     * the initialisation is complete. Once the lock is released the session
     * variables become read only. Generally `$write_session_data` is set to true unless
     * the module requires write access to session data (such as modules calling login or
     * logout).
     *
     * @param bool $allow_non_interactive allows non-interactive authentication
     * @param $bool $write_session_data whether to release the session lock
     * @return void
     */
    public function initUser($allow_non_interactive = true, bool $write_session_data = true) {
        $user_inited = false;
        $this->logger->log(LogLevel::DEBUG, 'SimpleID\Auth\AuthManager->initUser');

        if ($this->f3->exists('SESSION.auth.uid')) {
            $server_data_id = $this->f3->get('SESSION.auth.uid');
            $time = time();

            /** @var ?_SessionServerData $server_data */
            $server_data = $this->store->load(self::SESSION_SERVER_DATA_ITEM_TYPE, $server_data_id);

            if (($server_data != null) && ($server_data['psid'] == $this->psid)) {
                $this->auth_info = $this->f3->get('SESSION.auth');

                $store = StoreManager::instance();
                $user = $store->loadUser($this->auth_info['uid']);
                $this->f3->set('user', $user);

                if ($server_data['renewed_time'] < $time - self::SERVER_DATA_ROTATE_TIME) {
                    $server_data['renewed_time'] = $time;
                    $this->store->save(self::SESSION_SERVER_DATA_ITEM_TYPE, $server_data_id, $server_data, self::IDLE_SESSION_EXPIRES_IN);
                }

                $user_inited = true;
            }
        }

        if (!$user_inited && $allow_non_interactive) {
            $event = new NonInteractiveAuthEvent();
            \Events::instance()->dispatch($event);

            if ($event->isAuthSuccessful()) {
                $this->login($event);
                return;
            }
        }

        if ($write_session_data) {
            session_write_close();
            $this->session_open = false;
        }
    }

    /**
     * Returns whether a user has logged in
     *
     * @return bool true if a user has logged in
     */
    public function isLoggedIn() {
        return (isset($this->auth_info['uid']));
    }

    /**
     * Returns the current logged in user
     *
     * @return \SimpleID\Models\User|null the current logged in user
     */
    public function getUser() {
        if ($this->isLoggedIn()) return $this->f3->get('user');
        return null;
    }

    /**
     * Returns the authentication level achieved for this session.
     *
     * @return int the authentication level
     */
    public function getAuthLevel() {
        return (isset($this->auth_info['level'])) ? $this->auth_info['level'] : null;
    }

    /**
     * Returns the name of the modules that used to
     * authenticate the user in this session.
     * 
     * @return array<string> an array of fully qualified class names of the modules
     * involved in the authentication process
     */
    public function getAuthModuleNames() {
        return (isset($this->auth_info['modules'])) ? $this->auth_info['modules'] : null;
    }

    /**
     * Returns the time the user was authenticated (including via
     * automatic authentication).
     *
     * @return int the time
     */
    public function getAuthTime() {
        return (isset($this->auth_info['time'])) ? $this->auth_info['time'] : null;
    }

    /**
     * Returns the authentication context class references in relation
     * to the current authentication session.
     *
     * @return string the ACR
     */
    public function getACR() {
        if (isset($this->auth_info['acr'])) {
            return implode(' ', $this->auth_info['acr']);
        } else {
            return $this->f3->get('config.acr');
        }
    }

    /**
     * Sets the user specified by the parameter as the active user.
     * 
     * This is done by:
     * 
     * 1. Associating the user and authentication result with the current
     *    browser session maintained by PHP
     * 2. Storing the session ID against the user in the `login` cache type
     *
     * @param AuthResultInterface $result the authentication result
     * @param FormState $form_state the state of the login form
     * @return void
     */
    public function login(AuthResultInterface $result, ?FormState $form_state = null) {
        if (!$this->session_open) throw new \LogicException('Session variables are closed for further modification');

        if ($form_state == null) $form_state = new FormState();

        $store = StoreManager::instance();
        $user = $result->getUser();
        $level = $result->getAuthLevel();
        $modules = $result->getAuthModuleNames();
        $acr = $result->getACR();
        $time = time();

        if ($user == null) {
            if (isset($form_state['uid'])) {
                /** @var \SimpleID\Models\User $user */
                $user = $store->loadUser($form_state['uid']);
            } else {
                return;
            }
        }

        $this->f3->set('user', $user);

        $this->auth_info = [
            'uid' => $user['uid'],
            'level' => $level,
            'modules' => $modules,
            'time' => $time
        ];
        if (count($acr) > 0) $this->auth_info['acr'] = $acr;

        if ($level >= self::AUTH_LEVEL_NON_INTERACTIVE) {
            $this->refreshSession();

            $this->assignPersistentSessionID(true);
            $this->assignUALoginState(true);
            $this->f3->set('SESSION.auth', $this->auth_info);

            /** @var _SessionServerData $server_data */
            $server_data = [
                'psid' => $this->psid,
                'uaid' => $this->assignUAID(),
                'renewed_time' => $time
            ];

            $this->store->save(self::SESSION_SERVER_DATA_ITEM_TYPE, $user['uid'], $server_data, self::IDLE_SESSION_EXPIRES_IN);
        }
        if ($level > self::AUTH_LEVEL_NON_INTERACTIVE)
            $this->logger->log(LogLevel::INFO, 'Login successful: ' . $user['uid']);

        $event = new LoginEvent($result, $form_state);
        \Events::instance()->dispatch($event);
    }

    /**
     * Saves the login event in the user's activity log.
     *
     * @see LoginEvent
     * @return void
     */
    public function onLoginEvent(LoginEvent $event) {
        $store = StoreManager::instance();
        $user = $event->getUser();
        $level = $event->getAuthLevel();
        $form_state = $event->getFormState();
        $modules = $event->getAuthResult()->getAuthModuleNames();

        if ($level > self::AUTH_LEVEL_NON_INTERACTIVE) {
            if (!isset($form_state['auth_skip_activity'])) {
                $activity = [
                    'type' => 'browser',
                    'level' => $level,
                    'modules' => $modules,
                    'time' => $event->getTime()->getTimestamp(),
                ];
                if ($event->getIP()) $activity['remote'] = $event->getIP();
                if ($event->getUserAgent()) $activity['ua'] = $event->getUserAgent();

                $user->addActivity($this->assignUAID(), $activity);
                $store->saveUser($user);
            }
        }
    }

    /**
     * Logs out the user by deleting the relevant session information.
     * 
     * @return void
     */
    public function logout() {
        if (!$this->session_open) throw new \LogicException('Session variables are closed for further modification');
        $user = $this->getUser();

        // We deliberately proceed even if $user is null, but only call
        // the LogoutEvent if we have a user
        if ($user != null) {
            $event = new LogoutEvent($user);
            \Events::instance()->dispatch($event);

            $this->store->delete(self::SESSION_SERVER_DATA_ITEM_TYPE, $user['uid']);

            $this->logger->log(LogLevel::INFO, 'Logout: ' . $user['uid']);
        }

        $this->f3->clear('user');
        $this->auth_info = [];

        $this->resetSession();
    }


    /**
     * Assigns and returns a unique ID for the user agent (UAID).
     *
     * A UAID uniquely identifies the user agent (e.g. browser) used to
     * make the HTTP request.  The UAID is stored in a long-dated
     * cookie.  Therefore, the UAID may be useful for security purposes.
     *
     * This function will look for a cookie sent by the user agent with
     * the name returned by {@link getCookieName()} with a suffix
     * of uaid.  If the cookie does not exist, it will generate a
     * UAID and return it to the user agent with a Set-Cookie
     * response header.
     *
     * @param bool $reset true to reset the UAID regardless of whether
     * the cookie is present
     * @return string the UAID
     */
    public function assignUAID($reset = false) {
        $name = 'COOKIE.' . $this->getCookieName('uaid');

        if (($this->f3->exists($name) === true) && !$reset) {
            $uaid = $this->f3->get($name);
        } else {
            $rand = new Random();
            $uaid = $rand->id();
        }

        $this->f3->set($name, $uaid, SIMPLEID_ETERNAL_TOKEN_EXPIRES_IN);

        return $uaid;
    }


    /**
     * Assigns and returns a persistent session ID.
     * 
     * The PHP session ID is refreshed regularly, and therefore does not uniquely
     * identify the current session. The persistent session ID is stored as
     * a session variable and is persisted across PHP sessions. It is reset with
     * each successful login (and implicitly every logout as the existing
     * PHP session is destroyed).
     * 
     * This function will look for a session variable called `psid`.
     * If the session variable does not exist, it will generate a
     * persistent session ID and stores it as a session variable.
     * 
     * @param bool $reset true to reset the PSID
     * @return string
     * @see refreshSession()
     */
    public function assignPersistentSessionID($reset = false) {
        if ($this->f3->exists('SESSION.psid') && !$reset) {
            $this->psid = $this->f3->get('SESSION.psid');
        } else {
            $rand = new Random();
            $this->psid = $rand->id();
            $this->f3->set('SESSION.psid', $this->psid);
        }

        return $this->psid;
    }

    /**
     * Assigns and returns a unique login state for the current
     * authenticated session with user agent (UALS).
     *
     * A UALS uniquely identifies the current authenticated session with
     * the user agent (e.g. browser).  It is reset with each successful
     * login and logout.  The cookie associated with a UALS is only
     * valid for the current session.
     *
     * This function will look for a cookie sent by the user agent with
     * the name returned by {@link getCookieName()} with a suffix
     * of uals.  If the cookie does not exist, it will generate a
     * UALS and return it to the user agent with a Set-Cookie
     * response header.
     *
     * @param bool $reset true to reset the UALS
     * @return string the UALS
     */
    public function assignUALoginState($reset = false) {
        $name = $this->getCookieName('uals');
        if (($this->f3->exists('COOKIE.' . $name) === true) && !$reset) {
            $this->ua_login_state = $this->f3->get('COOKIE.' . $name);
        } else {
            // We use a random identifier instead of PSID because the $this->psid
            // may be stale on logout
            $rand = new Random();
            $opaque = new OpaqueIdentifier();

            $this->ua_login_state = $opaque->generate($this->assignUAID() . ':' . $rand->id());

            // We don't use f3->set->COOKIE, as this automatically sets the cookie to be httponly
            // We want this to be script readable.
            $jar = $this->f3->get('JAR');
            unset($jar['lifetime']);
            unset($jar['expire']);
            $jar['httponly'] = false;
            setcookie($this->getCookieName('uals'), $this->ua_login_state, $jar);
        }

        return $this->ua_login_state;
    }

    /**
     * Returns a relatively unique cookie name based on a specified suffix.
     *
     * @param string $suffix the cookie name suffix
     * @return string the cookie name
     */
    public function getCookieName($suffix) {
        if (self::$cookie_prefix == NULL) {
            $opaque = new OpaqueIdentifier();
            self::$cookie_prefix = substr($opaque->generate('cookie'), -9) . '_';
        }
        return self::$cookie_prefix . $suffix;
    }

    /**
     * {@inheritdocs}
     * 
     * @return mixed
     */
    public function dump(): mixed {
        return $this->auth_info;
    }
}


?>

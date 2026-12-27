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

use \Cache;
use Psr\Log\LogLevel;
use SimpleID\Auth\CredentialEvent;
use SimpleID\Auth\LoginFormBuildEvent;
use SimpleID\Auth\NonInteractiveAuthEvent;
use SimpleID\Crypt\Random;
use SimpleID\Crypt\SecurityToken;
use SimpleID\Store\StoreManager;
use SimpleID\Util\Events\GenericStoppableEvent;
use SimpleID\Util\UI\Template;

/**
 * An authentication scheme that provides automatic authentication
 * via a cookie stored in the user agent.
 * 
 * @phpstan-type _RememberMeCookieData array{typ: string, id: string, uid: string, tk: string}
 * @phpstan-type _RememberMeData array{expires: int, uaid: string, token_hash: string, created_time: int, last_activity: int}
 * @phpstan-import-type _SessionServerData from AuthManager
 * 
 */
class RememberMeAuthSchemeModule extends AuthSchemeModule {
    /** Maximum number of remember-me cookies */
    public const MAX_RECORDS = 5;

    /** 
     * The name of the cookie
     * 
     * @var string
     */
    protected $cookie_name = null;

    /**
     * Run post-initialisation procedures.  This event is only called in the main
     * SimpleID invocation, and not during the upgrade process.
     *
     * @return void
     */
    public function onPostInit(GenericStoppableEvent $event) {
        $this->cookie_name = $this->auth->getCookieName('auth');
    }

    /**
     * Attempts to automatically login using the auto login cookie
     * 
     * @see NonInteractiveAuthEvent
     * @return void
     */
    public function onNonInteractiveAuthEvent(NonInteractiveAuthEvent $event) {
        if ($this->cookie_name == null) return;
        if (!$this->f3->exists('COOKIE.' . $this->cookie_name)) return;
       
        $cookie = $this->f3->get('COOKIE.' . $this->cookie_name);

        $token = new SecurityToken();
        /** @var _RememberMeCookieData $cookie_data */
        $cookie_data = $token->getPayload($cookie);

        if (($cookie_data === null) || !isset($cookie_data['typ']) || !isset($cookie_data['uid']) || !isset($cookie_data['id']) || !isset($cookie_data['tk'])) {
            $this->logger->log(LogLevel::NOTICE, 'Automatic login: Invalid token - clearing');
            $this->removeRecord();
            return;
        }
    
        if ($cookie_data['typ'] != 'rememberme') return;

        $this->logger->log(LogLevel::DEBUG, 'Automatic login token detected', $cookie_data);

        $store = StoreManager::instance();
        $cache = Cache::instance();
        $cache_name = rawurlencode($cookie_data['uid']) . '.login';

        // Load the user
        $test_user = $store->loadUser($cookie_data['uid']);
        if ($test_user == null) {
            $this->logger->log(LogLevel::WARNING, 'Automatic login token accepted for ' . $cookie_data['uid'] . ', but no such user exists');
            return;
        }

        /** @var ?_RememberMeData $data */
        $data = $test_user->get('rememberme.data.' . $cookie_data['id']);
        if ($data == null) {
            $this->logger->log(LogLevel::WARNING, 'Automatic login record not found: ' . $cookie_data['id']);
            // Clear the cookie
            $this->f3->set('COOKIE.' . $this->cookie_name, '', -SIMPLEID_SHORT_TOKEN_EXPIRES_IN);
            return;
        }

        if(!hash_equals($data['token_hash'], hash('sha256', $cookie_data['tk']))) {
            $this->logger->log(LogLevel::WARNING, 'Automatic login: Token does not match - clearing');
            $this->removeRecord($cookie_data['id'], $test_user);
            return;
        }

        if ($data['expires'] < time()) {  // Cookie expired
            $this->logger->log(LogLevel::NOTICE, 'Automatic login: Expired - clearing');
            $this->removeRecord($cookie_data['id'], $test_user);
            return;
        }

        if ($data['uaid'] != $this->auth->assignUAID()) {
            $this->logger->log(LogLevel::WARNING, 'Automatic login: User agent ID does not match - clearing');
            $this->removeRecord($cookie_data['id'], $test_user);
            return;
        }

        if ($cache->exists($cache_name)) {
            // There may be an existing session. We only accept if it is the same UAID as we will be taking
            // over that session.
            /** @var _SessionServerData $server_data */
            $server_data = $cache->get($cache_name);
            if ($server_data['uaid'] != $this->auth->assignUAID()) {
                $this->logger->log(LogLevel::NOTICE, 'Automatic login: Token accepted, but existing concurrent session');
                // OPTIONAL - set UI message
                return;
            }
        }

        $this->logger->log(LogLevel::INFO, 'Automatic login token accepted for ' . $cookie_data['uid']);
        $this->updateRecord($cookie_data['id'], $test_user);

        $event->setUser($test_user, static::class);
        $event->setAuthLevel(AuthManager::AUTH_LEVEL_NON_INTERACTIVE);
    }

    /**
     * Displays the login form, with a remember-me checkbox.
     *
     * @param LoginFormBuildEvent $event
     * @return void
     */
    public function onLoginFormBuild(LoginFormBuildEvent $event) {
        $form_state = $event->getFormState();

        if ($form_state['mode'] == AuthManager::MODE_IDENTIFY_USER) {
            $tpl = Template::instance();
            $event->addBlock('auth_rememberme', $tpl->render('auth_rememberme.html', false), 10, [ 'region' => LoginFormBuildEvent::OPTIONS_REGION ]);
        }
    }

    /**
     * Processes the login form by storing the user's remember-me setting
     * in the form state.
     *
     * @param LoginFormSubmitEvent $event
     * @return void
     */
    public function onLoginFormSubmit(LoginFormSubmitEvent $event) {
        $form_state = $event->getFormState();

        if (in_array($form_state['mode'], [ AuthManager::MODE_IDENTIFY_USER, AuthManager::MODE_CREDENTIALS ])) {
            if ($this->f3->exists('POST.rememberme') === true) {
                $form_state['rememberme'] = $this->f3->get('POST.rememberme');
            } elseif ($form_state->exists('rememberme')) {
                if (!$this->f3->exists('POST.rememberme'))
                    $form_state->unset('rememberme');
            }
        }
    }

    /**
     * Completes the login process by issuing a auto login cookie (if
     * so selected by the user).
     *
     * @see LoginEvent
     * @return void
     */
    public function onLoginEvent(LoginEvent $event) {
        $level = $event->getAuthLevel();
        $form_state = $event->getFormState();

        if (($level == AuthManager::MODE_CREDENTIALS) && isset($form_state['rememberme']) && ($form_state['rememberme'] == 1)) {
            $this->updateRecord();
        }
    }

    /**
     * @return void
     */
    public function onLogoutEvent(LogoutEvent $event) {
        if ($this->f3->exists('COOKIE.' . $this->cookie_name)) {
            $cookie = $this->f3->get('COOKIE.' . $this->cookie_name);

            $token = new SecurityToken();
            /** @var ?_RememberMeCookieData $cookie_data */
            $cookie_data = $token->getPayload($cookie);
            if ($cookie_data != null) $this->removeRecord($cookie_data['id']);
        }
    }

    /**
     * @return void
     */
    public function onCredentialEvent(CredentialEvent $event) {
        if ($event->getAuthModuleName() != self::class) {
            // Remove all records
            $this->removeRecord();
        }
    }

    /**
     * Removes the auto login records.
     * 
     * The auto login cookie is also removed from the user agent.
     *
     * @param ?string $id the ID record to remove, or if null, remove all records for the user
     * @param ?\SimpleID\Models\User $user the user to update, or null to update the
     * current logged-in user
     * @return void
     */
    public function removeRecord($id = null, $user = null) {
        $store = StoreManager::instance();

        if ($user == null) $user = $this->auth->getUser();

        if ($user != null) {
            if ($id != null) {
                $user->unset('rememberme.data.' . $id);
            } else {
                $user->unset('rememberme.data');
            }
            $store->saveUser($user);
        }

        if ($this->f3->exists('COOKIE.' . $this->cookie_name)) {
            // We don't use f3->clear->COOKIE, as this only sets the expiry date to the end of the
            // current session. Instead we set $ttl to be negative, to ensure the cookie is actually expired.
            $this->f3->set('COOKIE.' . $this->cookie_name, '', -SIMPLEID_SHORT_TOKEN_EXPIRES_IN);
        }
    }

    /**
     * Creates or updates an auto login record. The record is saved with the user data.
     * 
     * A reference to the record is also sent to the user agent as a cookie.
     *
     * @param string $id the ID of the series of auto login cookies,  Cookies
     * belonging to the same user and computer have the same ID.  If none is specified,
     * one will be generated
     * @param ?\SimpleID\Models\User $user the user to update, or null to update the
     * current logged-in user
     * @param int $ttl the time at which the record will expire.
     * @return void
     */
    protected function updateRecord($id = NULL, $user = null, $ttl = SIMPLEID_LONG_TOKEN_EXPIRES_IN) {
        $store = StoreManager::instance();
        if ($user == null) $user = $this->auth->getUser();

        $rand = new Random();
        $time = time();
        
        if ($id == NULL) {
            $this->logger->log(LogLevel::DEBUG, 'Automatic login token created for ' . $user['uid']);

            $id = $rand->id();

            $expires = $time + $ttl;
            /** @var _RememberMeData $data */
            $data = [
                'created_time' => $time,
                'expires' => $expires,
                'uaid' => $this->auth->assignUAID(),
            ];
        } else {
            $this->logger->log(LogLevel::DEBUG, 'Automatic login token renewed for ' . $user['uid']);

            /** @var _RememberMeData $data */
            $data = $user->get('rememberme.data.' . $id);
        }

        $data['last_activity'] = $time;

        $token = $rand->secret();
        $token_hash = hash('sha256', $token);
        $data['token_hash'] = $token_hash;

        if ($user->exists('rememberme.data') && (count($user->get('rememberme.data')) > self::MAX_RECORDS - 1)) {
            $records = $user->get('rememberme.data');
            uasort($records, fn($x, $y) => $y['last_activity'] <=> $x['last_activity']);

            $records = array_slice($records, 0, self::MAX_RECORDS - 1, true);
            $user->set('rememberme.data', $records);
        }

        $user->set('rememberme.data.' . $id, $data);
        $store->saveUser($user);

        /** @var _RememberMeCookieData $cookie_data */
        $cookie_data = [
            'typ' => 'rememberme',
            'id' => $id,
            'uid' => $user['uid'],
            'tk' => $token,
        ];
        
        $token = new SecurityToken();
        $cookie = $token->generate($cookie_data);
        
        $this->f3->set('COOKIE.' . $this->cookie_name, $cookie, SIMPLEID_LONG_TOKEN_EXPIRES_IN);
    }
}
?>
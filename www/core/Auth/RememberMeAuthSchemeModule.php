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
 */
class RememberMeAuthSchemeModule extends AuthSchemeModule {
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
        $data = $token->getPayload($cookie);

        if ($data === null) {
            $this->logger->log(LogLevel::NOTICE, 'Automatic login: Invalid token - clearing');
            $this->removeCookie();
            return;
        }
    
        if ($data['typ'] != 'rememberme') return;

        $this->logger->log(LogLevel::DEBUG, 'Automatic login token detected', $data);
    
        if ($data['exp'] < time()) {  // Cookie expired
            $this->logger->log(LogLevel::NOTICE, 'Automatic login: Expired - clearing');
            $this->removeCookie();
            return;
        }

        if ($data['uaid'] != $this->auth->assignUAID()) {
            $this->logger->log(LogLevel::WARNING, 'Automatic login: User agent ID does not match - clearing');
            $this->removeCookie();
            return;
        }

        $store = StoreManager::instance();

        // Load the user, tag it as an auto log in
        $test_user = $store->loadUser($data['uid']);
        
        if ($test_user != NULL) {
            $this->logger->log(LogLevel::INFO, 'Automatic login token accepted for ' . $data['uid']);
            $event->setUser($test_user, static::class);
            $event->setAuthLevel(AuthManager::AUTH_LEVEL_NON_INTERACTIVE);
        } else {
            $this->logger->log(LogLevel::WARNING, 'Automatic login token accepted for ' . $data['uid'] . ', but no such user exists');
        }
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
            $this->createCookie();
        }
    }

    /**
     * @return void
     */
    public function onLogoutEvent(LogoutEvent $event) {
        $this->removeCookie();
    }

    /**
     * @return void
     */
    public function onCredentialEvent(CredentialEvent $event) {
        if ($event->getAuthModuleName() != self::class) {
            $this->removeCookie();
        }
    }

    /**
     * Removes the auto login cookie from the user agent.
     *
     * @return void
     */
    public function removeCookie() {
        if ($this->f3->exists('COOKIE.' . $this->cookie_name)) {
            // We don't use f3->clear->COOKIE, as this only sets the expiry date to the end of the
            // current session. Instead we set $ttl to be negative, to ensure the cookie is actually expired.
            $this->f3->set('COOKIE.' . $this->cookie_name, '', -SIMPLEID_SHORT_TOKEN_EXPIRES_IN);
        }
    }

    /**
     * Creates a auto login cookie.  The login cookie will be based on the
     * current log in user.
     *
     * @param string $id the ID of the series of auto login cookies,  Cookies
     * belonging to the same user and computer have the same ID.  If none is specified,
     * one will be generated
     * @param int $expires the time at which the cookie will expire.  If none is specified
     * the time specified in {@link SIMPLEID_REMEMBERME_EXPIRES_IN} will be
     * used
     * @return void
     */
    protected function createCookie($id = NULL, $expires = NULL) {
        $user = $this->auth->getUser();

        $rand = new Random();
        
        if ($expires == NULL) {
            $this->logger->log(LogLevel::DEBUG, 'Automatic login token created for ' . $user['uid']);
        } else {
            $this->logger->log(LogLevel::DEBUG, 'Automatic login token renewed for ' . $user['uid']);
        }
        
        if ($id == NULL) $id = $rand->id();
        
        if ($expires == NULL) $expires = time() + SIMPLEID_LONG_TOKEN_EXPIRES_IN;

        $data = [
            'typ' => 'rememberme',
            'id' => $id,
            'uid' => $user['uid'],
            'exp' => $expires,
            'uaid' => $this->auth->assignUAID(),
        ];
        
        $token = new SecurityToken();
        $cookie = $token->generate($data);
        
        $this->f3->set('COOKIE.' . $this->cookie_name, $cookie, SIMPLEID_LONG_TOKEN_EXPIRES_IN);
    }
}
?>
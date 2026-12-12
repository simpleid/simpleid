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

use SimpleID\ModuleManager;
use Psr\Log\LogLevel;
use SimpleID\Auth\AuthManager;
use SimpleID\Auth\AuthSchemeInfoCollectionEvent;
use SimpleID\Auth\LoginFormBuildEvent;
use SimpleID\Crypt\Random;
use SimpleID\Crypt\SecurityToken;
use SimpleID\Models\User;
use SimpleID\Store\StoreManager;
use SimpleID\Util\Events\UIBuildEvent;
use SimpleID\Util\Forms\FormSubmitEvent;
use SimpleID\Util\UI\Template;
use SimpleJWT\Crypt\AlgorithmFactory;
use SimpleJWT\Keys\KeyFactory;
use SimpleJWT\Keys\KeySet;
use SimpleJWT\Util\Util as SimpleJWTUtil;

/**
 * An authentication scheme module that uses Passkeys and security keys with WebAuthn.
 * 
 * **Passkeys** are used to identify users (under
 * {@link AuthManager::MODE_IDENTIFY_USERS}).
 * 
 * **Security keys** may be used as a second factor for login verification (under
 * {@link AuthManager::MODE_VERIFY}).  This
 * module restricts security keys to cross-platform attachments only.
 */
class WebAuthnAuthSchemeModule extends AuthSchemeModule {
    const USE_PASSKEY = 'passkey';
    const USE_VERIFY = 'verify';

    /** @var array<int, string> */
    static $cose_alg_map = [
        -257 => 'RS256',
        -7 => 'ES256'
    ];

    static function init($f3) {
        $f3->route('GET|POST /auth/webauthn', 'SimpleID\Auth\WebAuthnAuthSchemeModule->setup');
        $f3->route('POST @webauthn_challenge: /auth/webauthn/challenge [ajax]', 'SimpleID\Auth\WebAuthnAuthSchemeModule->createChallenge');
        $f3->map('/auth/webauthn/credentials/@id', 'SimpleID\Auth\WebAuthnAuthSchemeModule');
    }

    public function __construct() {
        parent::__construct();
        
        $mgr = ModuleManager::instance();
        $mgr->loadModule('SimpleID\Auth\RecoveryCodeAuthSchemeModule');
    }

    /**
     * API endpoint to create a random challenge that can be verified
     * using this module.
     * 
     * @return void
     */
    public function createChallenge() {
        $this->checkHttps('error', true);

        $token = new SecurityToken();
        if (!$this->f3->exists('HEADERS.X-Request-Token') || !$token->verify($this->f3->get('HEADERS.X-Request-Token'), 'webauthn')) {
            $this->f3->status(401);
            print json_encode([
                'error' => 'unauthorized',
                'error_description' => $this->f3->get('intl.common.unauthorized')
            ]);
            return;
        }

        $rand = new Random();
        $challenge = SimpleJWTUtil::base64url_encode($rand->bytes(32));

        // Wrap the challenge in a SecurityToken to ensure it is only used once
        $nonce = $token->generate($challenge, SecurityToken::OPTION_NONCE);
        
        header('Content-Type: application/json');

        print json_encode([
            'challenge' => $challenge,
            'nonce' => $nonce,
            'expires_in' => SecurityToken::NONCE_EXPIRES_IN,
        ]);
    }

    /**
     * API endpoint to delete a stored credential
     * 
     * @param \Base $f3
     * @param array<string, mixed> $params
     * @return void
     */
    public function delete($f3, $params) {
        $this->checkHttps('error', true);
        parse_str($this->f3->get('BODY'), $delete);

        header('Content-Type: application/json');

        $token = new SecurityToken();
        if (!$this->f3->exists('HEADERS.X-Request-Token') || !$token->verify($this->f3->get('HEADERS.X-Request-Token'), 'my_credentials')) {
            $this->f3->status(401);
            print json_encode([
                'error' => 'unauthorized',
                'error_description' => $this->f3->get('intl.common.unauthorized'),
            ]);
            return;
        }

        $auth = AuthManager::instance();
        $user = $auth->getUser();

        // $params['id'] is escaped using brackets
        if (!$user->exists('webauthn.credentials.[' . $params['id'] . ']')) {
            $this->f3->status(404);
            print json_encode([
                'error' => 'not_found',
                'error_description' => $this->f3->get('intl.common.not_found')
            ]);
            return;
        }

        $user->unset('webauthn.credentials.[' . $params['id'] . ']');

        $event = new CredentialEvent($user, CredentialEvent::CREDENTIAL_DELETED_EVENT, self::class, $params['id']);
        \Events::instance()->dispatch($event);

        
        $store = StoreManager::instance();
        $store->saveUser($user);

        print json_encode([
            'result' => 'success',
            'result_description' => $this->f3->get('intl.core.auth_webauthn.credential_delete_success')
        ]);
    }

    /**
     * Displays the page to add a WebAuthn credential.
     * 
     * @return void
     */
    public function setup() {
        $auth = AuthManager::instance();
        $store = StoreManager::instance();
        /** @var User $user */
        $user = $auth->getUser();

        $tpl = Template::instance();
        $token = new SecurityToken();

        // Require HTTPS, redirect if necessary
        $this->checkHttps('redirect', true);
    
        if (!$auth->isLoggedIn()) {
            $this->f3->reroute('/my/dashboard');
            return;
        }

        if ($this->f3->exists('POST.result')) {
            if (($this->f3->exists('POST.tk') === false) || (!$token->verify($this->f3->get('POST.tk'), 'webauthn'))) {
                $this->f3->set('message', $this->f3->get('intl.common.invalid_tk'));
                $this->f3->mock('GET /my/dashboard');
                return;
            }

            $use = $this->f3->get('POST.use');
            if (!in_array($use, [ self::USE_PASSKEY, self::USE_VERIFY ])) $use = self::USE_VERIFY;

            $credential = $this->processNewCredential($this->f3->get('POST.challenge'), $this->f3->get('POST.nonce'), $this->f3->get('POST.result'), $use, $this->f3->get('POST.name'));

            if ($credential == null) {
                $this->f3->set('message', $this->f3->get('intl.core.auth_webauthn.credential_add_error'));
            } else {
                $user->set('webauthn.credentials.' . $credential['id'], $credential);
                $store->saveUser($user);

                $event = new CredentialEvent($user, CredentialEvent::CREDENTIAL_ADDED_EVENT, self::class, $credential['id']);
                \Events::instance()->dispatch($event);

                $this->f3->set('message', $this->f3->get('intl.core.auth_webauthn.credential_add_success'));
                if ($use == self::USE_VERIFY) {
                    $this->f3->mock('POST /auth/recovery');
                } else {
                    $this->f3->mock('GET /my/dashboard');
                }
                return;
            }
        }

        $rp_name = ($this->f3->exists('config.site_title')) ? $this->f3->get('config.site_title') : 'SimpleID';
        $base_options = [
            'rp' => [
                'id' => $this->getRpId(),
                'name' => $rp_name
            ],
            'user' => [
                'id' => SimpleJWTUtil::base64url_encode($user->getPairwiseIdentity('webauthn')),
                'name' => ($user->exists('userinfo.nickname')) ? $user->get('userinfo.nickname') : $user['uid'],
                'displayName' => $user->getDisplayName()
            ],
            'pubKeyCredParams' => array_map(function ($n) { return [ 'alg' => $n, 'type' => 'public-key' ]; }, array_keys(self::$cose_alg_map)),
            'authenticatorSelection' => [
                'userVerification' => 'preferred'
            ],
            'timeout' => SIMPLEID_USER_PRESENT_EXPIRES_IN * 1000, // milliseconds
            'attestation' => 'none',
        ];
        if (isset($user['webauthn']['credentials']))
            $base_options['excludeCredentials'] = $this->getSavedCredentials($user);

        $use_options = [
            self::USE_PASSKEY => [
                'hints' => [ 'client-device', 'hybrid' ],
                'authenticatorSelection' => [
                    'authenticatorAttachment' => 'platform',
                    'residentKey' => 'required',
                ],
            ],
            self::USE_VERIFY => [
                'hints' => [ 'security-key', 'client-device' ],
                'authenticatorSelection' => [
                    'authenticatorAttachment' => 'cross-platform',
                    'residentKey' => 'discouraged',
                ],
            ]
        ];
        
        $tk = $token->generate('webauthn', SecurityToken::OPTION_BIND_SESSION);
        $this->f3->set('tk', $tk);

        $this->f3->set('create_credential_app_options', [
            'tk' => $tk,
            'url' => $this->getCanonicalURL('@webauthn_challenge', '', 'https'),
            'baseCreateOptions' => $base_options,
            'useCreateOptions' => $use_options
        ]);

        $this->f3->set('otp_recovery_url', 'https://simpleid.org/docs/2/common-problems/#otp');

        $this->f3->set('js_data.intl.challenge_error',  $this->f3->get('intl.core.auth_webauthn.challenge_error'));
        $this->f3->set('js_data.intl.browser_error',  $this->f3->get('intl.core.auth_webauthn.browser_error'));

        $this->f3->set('page_class', 'is-dialog-page');
        $this->f3->set('title', $this->f3->get('intl.core.auth_webauthn.webauthn_title'));
        $this->f3->set('layout', 'auth_webauthn_setup.html');

        header('X-Frame-Options: DENY');
        print $tpl->render('page.html');
    }

    /**
     * @param AuthSchemeInfoCollectionEvent $event
     * @return void
     */
    public function onAuthSchemeInfoCollectionEvent(AuthSchemeInfoCollectionEvent $event) {
        $auth = AuthManager::instance();
        $user = $auth->getUser();

        $event->addCreateCredentialTypeItem(self::class, $this->f3->get('intl.core.auth_webauthn.menu_title'), AuthManager::MODE_CREDENTIALS, [
            'type' => AuthSchemeInfoCollectionEvent::ACTION_TYPE_FORM,
            'url' => 'auth/webauthn'
        ]);

        $credentials = $this->getSavedCredentials($user, null, true);
        if (count($credentials) > 0) {
            $credentialList = [];
            foreach ($credentials as $credential) {
                $credentialList[] = [
                    'id' => $credential['id'],
                    'subtype' => ($credential['use'] == self::USE_PASSKEY) ? $this->f3->get('intl.core.auth_webauthn.dashboard_passkey_label') : $this->f3->get('intl.core.auth_webauthn.dashboard_verify_label'),
                    'title' => $credential['display_name'],
                    'first_time' => $credential['activity']['first_time'],
                    'last_time' => $credential['activity']['last_time'],
                    'actions' => [
                        [
                            'type' => AuthSchemeInfoCollectionEvent::ACTION_TYPE_AJAX,
                            'title' => $this->f3->get('intl.common.delete'),
                            'confirm' => $this->f3->get('intl.core.auth_webauthn.credential_confirm_delete'),
                            'class' => 'is-danger',
                            'url' => 'auth/webauthn/credentials/' . $credential['id'],
                            'params' => [ 'method' => 'DELETE' ]
                        ]
                    ]
                ];
            }

            $event->addUserCredentialList(self::class, $this->f3->get('intl.core.auth_webauthn.credential_list_title'), AuthManager::MODE_CREDENTIALS, $credentialList, 0, true);
        }
    }

    /**
     * @param LoginFormBuildEvent $event
     * @return void
     */
    public function onLoginFormBuild(LoginFormBuildEvent $event) {
        $form_state = $event->getFormState();

        if (in_array($form_state['mode'], [AuthManager::MODE_IDENTIFY_USER, AuthManager::MODE_VERIFY, AuthManager::MODE_REENTER_CREDENTIALS])) {
            $additional = [];
            $allow_credentials = [];
            $tpl = Template::instance();

            $token = new SecurityToken();
            $tk = $token->generate('webauthn', SecurityToken::OPTION_BIND_SESSION);

            if ($form_state['mode'] == AuthManager::MODE_IDENTIFY_USER) {
                $additional = [ 'region' => LoginFormBuildEvent::SECONDARY_REGION, 'title' => $this->f3->get('intl.core.auth_webauthn.login_block_title') ];

                $this->f3->set('webauthn_use', self::USE_PASSKEY);
            } elseif (($form_state['mode'] == AuthManager::MODE_VERIFY) || ($form_state['mode'] == AuthManager::MODE_REENTER_CREDENTIALS)) {
                $auth = AuthManager::instance();
                $store = StoreManager::instance();

                /** @var \SimpleID\Models\User $test_user */
                $test_user = $store->loadUser($form_state['uid']);
                if (!$test_user->exists('webauthn.credentials')) return;

                if ($form_state['mode'] == AuthManager::MODE_VERIFY) {
                    // If mode is MODE_VERIFY, we only allow credentials with use of USE_VERIFY
                    $allow_credentials = $this->getSavedCredentials($test_user, self::USE_VERIFY);

                    $uaid = $auth->assignUAID();
                    if ($test_user->exists('webauthn.remember') && in_array($uaid, $test_user->get('webauthn.remember'))) {
                        $event->stopPropagation();
                        return;
                    }

                    $this->f3->set('otp_recovery_url', 'https://simpleid.org/docs/2/common-problems/#otp');
                    $block_title = $this->f3->get('intl.core.auth_webauthn.verify_block_title');
                    $instructions_label = $this->f3->get('intl.core.auth_webauthn.webauthn_instructions_label');
                } else {
                    $allow_credentials = $this->getSavedCredentials($test_user);
                    $block_title = $this->f3->get('intl.core.auth_webauthn.reenter_credentials_block_title');
                    $instructions_label = $this->f3->get('intl.core.auth_webauthn.webauthn_reenter_credentials_instructions_label');
                }
                
                if (count($allow_credentials) == 0) return;

                $additional = [ 'showSubmitButton' => false, 'title' => $block_title ];

                $this->f3->set('webauthn_use', self::USE_VERIFY);
                $this->f3->set('instructions_label', $instructions_label);
            }

            $options = [
                'mediation' => 'required',
                'publicKey' => [
                    'userVerification' => 'required',
                    'timeout' => SIMPLEID_USER_PRESENT_EXPIRES_IN * 1000, // milliseconds
                    'rpId' => $this->getRpId(),
                    'allowCredentials' => $allow_credentials
                ]
            ];
            $this->f3->set('request_credential_app_options', [
                'tk' => $tk,
                'url' => $this->getCanonicalURL('@webauthn_challenge', '', 'https'),
                'baseRequestOptions' => $options
            ]);

            $this->f3->set('js_data.intl.challenge_error',  $this->f3->get('intl.core.auth_webauthn.challenge_error'));
            $this->f3->set('js_data.intl.browser_error',  $this->f3->get('intl.core.auth_webauthn.browser_error'));

            $event->addBlock('auth_webauthn', $tpl->render('auth_webauthn_verify.html', false), 0, $additional);
        }
    }

    /**
     * @param LoginFormSubmitEvent $event
     * @return void
     */
    public function onLoginFormSubmit(LoginFormSubmitEvent $event) {
        $store = StoreManager::instance();
        $form_state = $event->getFormState();
        $process_submit = false;

        if (($form_state['mode'] == AuthManager::MODE_IDENTIFY_USER) && $this->f3->exists('POST.op') && ($this->f3->exists('POST.op') == 'auth_webauthn')) {
            $credential = json_decode($this->f3->get('POST.webauthn.result'), true);
            /** @var User|null $test_user */
            $test_user = $store->findUser('webauthn.credentials', $credential['id']);

            if ($test_user == null) {
                $event->addMessage($this->f3->get('intl.core.auth_webauthn.credential_match_error'));
                $event->setInvalid();
                return;
            }

            // Check that the credential's use is 'passkey'
            $test_credentials = $test_user->get('webauthn.credentials');
            $test_credential = $test_credentials[$credential['id']];
            if ($test_credential['use'] != self::USE_PASSKEY) {
                $event->addMessage($this->f3->get('intl.core.auth_webauthn.credential_use_error'));
                $event->setInvalid();
                return;
            }

            $form_state['uid'] = $test_user['uid'];
            $process_submit = true;
        } elseif (in_array($form_state['mode'], [AuthManager::MODE_VERIFY, AuthManager::MODE_REENTER_CREDENTIALS]) && $this->isBlockActive('auth_webauthn')) {
            $process_submit = true;
        }

        if ($process_submit) {
            /** @var \SimpleID\Models\User $test_user */
            $test_user = $store->loadUser($form_state['uid']);
            $test_credentials = $test_user->get('webauthn.credentials');

            $result = $this->verifyCredential($this->f3->get('POST.webauthn.challenge'), $this->f3->get('POST.webauthn.nonce'), $test_credentials, $this->f3->get('POST.webauthn.result'));
            
            if ($result === false) {
                $event->addMessage($this->f3->get('intl.core.auth_webauthn.credential_verify_error'));
                $event->setInvalid();
                return;
            }

            if (($form_state['mode'] == AuthManager::MODE_VERIFY) && $this->f3->exists('POST.webauthn.remember') && ($this->f3->get('POST.webauthn.remember') == '1'))
                $form_state['webauthn_remember'] = 1;

            // Update activity.sign_count, activity.last_time
            $prefix = 'webauthn.credentials.[' . $result['credential_id'] . ']';
            $test_user->set($prefix . '.activity.last_time', (new \DateTimeImmutable())->getTimestamp());
            $test_user->set($prefix . '.activity.sign_count', $result['sign_count']);
            $store->saveUser($test_user);

            $event->addAuthModuleName(self::class);
            $event->setUser($test_user);
            $event->setAuthLevel(AuthManager::AUTH_LEVEL_VERIFIED);
        }
    }

    /**
     * @see SimpleID\Auth\LoginEvent
     * @return void
     */
    public function onLoginEvent(LoginEvent $event) {
        $user = $event->getUser();
        $level = $event->getAuthLevel();
        $form_state = $event->getFormState();
        
        $auth = AuthManager::instance();
        $store = StoreManager::instance();

        if ($level >= AuthManager::AUTH_LEVEL_VERIFIED) {
            $user->set('auth_login_last_active_block.' . AuthManager::MODE_VERIFY, 'auth_webauthn');

            if (isset($form_state['webauthn_remember']) && ($form_state['webauthn_remember'] == 1)) {
                $uaid = $auth->assignUAID();
                $remember = $user['webauthn']['remember'];
                $remember[] = $uaid;
                $user->set('webauthn.remember', array_unique($remember));
            }

            $store->saveUser($user);
        }
    }

    /**
     * @return void
     */
    public function onLogoutEvent(LogoutEvent $event) {
        $tpl = Template::instance();
        $tpl->addAttachment('js', [
            'inline' => "document.addEventListener('DOMContentLoaded', () => { window.credentials.preventSilentAccess(); });"
        ]);
    }

    /**
     * Processes a new WebAuthn credential.  The new credential is represented
     * by PublicKeyCredential object (with AuthenticatorAttestationResponse).
     * 
     * This method checks that the credential creation response is valid and, if so, provides
     * a result array which can be saved in the user's profile.
     * 
     * Note that this method does not perform detailed checks on the
     * attestation data.
     * 
     * @param string $challenge the expected challenge value
     * @param string $nonce the expected nonce value provided by the {@link #createChallenge()}
     * method
     * @param string $new_credential_json the credential creation response
     * as a JSON string (with Uint8Array and Buffer values encoded as base64url)
     * @param ?string $display_name the name of the credential chosen
     * by the user
     * @return array<string, mixed>|null an array representing the credential
     * to be used in the user's profile, or null if the credential creation response
     * is not valid
     */
    protected function processNewCredential(string $challenge, string $nonce, string $new_credential_json, string $use, ?string $display_name = null): ?array {
        // 1. Check that nonce = challenge
        $token = new SecurityToken();
        if (!$token->verify($nonce, $challenge)) {
            return null;
        }

        // 2. Decode WebAuthn credential creation response
        $new_credential = json_decode($new_credential_json, true);

        // 3. Check client data
        $client_data = json_decode(SimpleJWTUtil::base64url_decode($new_credential['response']['clientDataJSON']), true);

        if ($client_data['type'] != 'webauthn.create') {
            $this->logger->log(LogLevel::ERROR, 'Invalid client type: expected webauthn.create, got ' . $client_data['type']);
            return null;
        }

        if ($client_data['origin'] != $this->getOrigin($this->f3->get('config.canonical_base_path'))) {
            $this->logger->log(LogLevel::ERROR, 'Invalid client origin: ' . $client_data['origin']);
            return null;
        }

        if (!$this->secureCompare($client_data['challenge'], $challenge)) {
            $this->logger->log(LogLevel::ERROR, 'Challenge value does not match: expected ' . $challenge . ', got ' . $client_data['challenge']);
            return null;
        }
    
        // 4. Check authenticator data
        $authenticator = new WebAuthnAuthenticatorData(SimpleJWTUtil::base64url_decode($new_credential['response']['authenticatorData']));
        $aaguid = $authenticator->getAAGUID();

        if ($aaguid != null) {
            // These are the most common authenticators
            // https://passkeydeveloper.github.io/passkey-authenticator-aaguids/explorer/
            $authenticator_names = [
                'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4' => 'Google Password Manager',
                '08987058-cadc-4b81-b6e1-30de50dcbe96' => 'Windows Hello',
                'dd4ec289-e01d-41c9-bb89-70fa845d4bf2' => 'iCloud Keychain'
            ];
            
            if (isset($authenticator_names[$aaguid])) {
                $authenticator_name = $authenticator_names[$aaguid];
            } else {
                $authenticator_name = null;
            }
        } else {
            $authenticator_name = null;
        }

        // 5. Convert public key from base64url encoded DER to JWK
        //    (by converting it to PEM first)
        $pem = wordwrap("-----BEGIN PUBLIC KEY-----\n" . strtr($new_credential['response']['publicKey'], '-_', '+/') . "\n-----END PUBLIC KEY-----\n", 64, "\n", true);
        $key = KeyFactory::create($pem, 'pem');

        // 6. Display name
        $time = new \DateTimeImmutable();
        if ($display_name == null) {
            if ($authenticator_name != null) {
                $display_name = $authenticator_name . ' - ' . $time->format(\DateTimeImmutable::ISO8601);
            } else {
                $display_name = $time->format(\DateTimeImmutable::ISO8601);
            }
        }

        // 7. Return result
        $result = [
            'id' => $new_credential['id'],
            'type' => $new_credential['type'],

            'display_name' => $display_name,
            'use' => $use,
            'authenticator' => [
                'aaguid' => $aaguid,
                'user_verified' => $authenticator->isUserVerified(),
                'backup_eligible' => $authenticator->isBackupEligible()
            ],
            'public_key' => [
                'jwk' => $key->getKeyData(),
                'alg' => self::$cose_alg_map[$new_credential['response']['publicKeyAlgorithm']],
                'transports' => $new_credential['response']['transports']
            ],
            'activity' => [
                'first_time' => $time->getTimestamp(),
                'last_time' => $time->getTimestamp(),
                'backed_up' => $authenticator->isBackedUp(),
                'sign_count' => $authenticator->getSignCount()
            ]
        ];

        return $result;
    }

    /**
     * Verifies a WebAuthn credential supplied by the browser against credentials that are
     * stored for a user.  The supplied credential is represented
     * by PublicKeyCredential object (with AuthenticatorAssertionResponse).
     * 
     * This method checks that the credential response is valid and, if so, provides
     * a result array which can be used to update the user's profile.
     * 
     * Note that this method does not perform detailed checks on the
     * assertion data.
     * 
     * @param string $challenge the expected challenge value
     * @param string $nonce the expected nonce value provided by the {@link #createChallenge()}
     * method
     * @param array<string, mixed> $stored_credentials an associative array of
     * credentials stored in the user's profile
     * @param string $credential_json the credential response
     * as a JSON string (with Uint8Array and Buffer values encoded as base64url)
     * @return array<string, mixed>|false an array representing the verification result,
     * or false if the credential response is not valid
     */
    protected function verifyCredential(string $challenge, string $nonce, array $stored_credentials, string $credential_json) {
        // 1. Check that nonce = challenge
        $token = new SecurityToken();
        if (!$token->verify($nonce, $challenge)) {
            return false;
        }

        // 2. Decode WebAuthn credential response
        $credential = json_decode($credential_json, true);

        // 3. Check if the credential ID has been stored
        if (!array_key_exists($credential['id'], $stored_credentials)) {
            return false;
        }

        $test_credential = $stored_credentials[$credential['id']];

        // 4. Verify signature
        $client_data_json = SimpleJWTUtil::base64url_decode($credential['response']['clientDataJSON']);
        $authenticator_data = SimpleJWTUtil::base64url_decode($credential['response']['authenticatorData']);
        if (!$this->verifySignature($credential['response']['signature'], $authenticator_data, $client_data_json, $test_credential['public_key'])) {
            return false;
        }

        // 5. Check client data
        $client_data = json_decode($client_data_json, true);

        if ($client_data['type'] != 'webauthn.get') {
            $this->logger->log(LogLevel::ERROR, 'Invalid client type: expected webauthn.get, got ' . $client_data['type']);
            return false;
        }

        if ($client_data['origin'] != $this->getOrigin($this->f3->get('config.canonical_base_path'))) {
            $this->logger->log(LogLevel::ERROR, 'Invalid client origin: ' . $client_data['origin']);
            return false;
        }

        if (!$this->secureCompare($client_data['challenge'], $challenge)) {
            $this->logger->log(LogLevel::ERROR, 'Challenge value does not match: expected ' . $challenge . ', got ' . $client_data['challenge']);
            return false;
        }

        // 6. Check authenticator data
        $authenticator = new WebAuthnAuthenticatorData($authenticator_data);

        $rpIdHash = SimpleJWTUtil::base64url_encode(hash('sha256', $this->getRpId(), true));
        if (!$this->secureCompare($authenticator->getRpIdHash(), $rpIdHash)) {
            $this->logger->log(LogLevel::ERROR, 'RP ID hash does not match: expected ' . $rpIdHash . ', got ' . $authenticator->getRpIdHash());
            return false;
        }

        if (!$authenticator->isUserPresent()) {
            $this->logger->log(LogLevel::ERROR, 'User present flag not set in authenticatorData');
            return false;
        }

        // If the user was verified when the credential was added, then the user
        // must be verified on each use
        if ($test_credential['authenticator']['user_verified'] && !$authenticator->isUserVerified()) {
            $this->logger->log(LogLevel::ERROR, 'User verified flag not set in authenticatorData when flag it was set on creation');
            return false;
        }

        $test_sign_count = $test_credential['activity']['sign_count'];
        if (($test_sign_count > 0) && ($authenticator->getSignCount() <= $test_sign_count)) {
            $this->logger->log(LogLevel::ERROR, 'Sign count too low: expected >' . $test_sign_count . ', got ' . $authenticator->getSignCount());
            return false;
        }

        // 7. Return result
        return [
            'credential_id' => $credential['id'],
            'user_ppid' => $credential['response']['userHandle'],
            'user_verified' => $authenticator->isUserVerified(),
            'backed_up' => $authenticator->isBackedUp(),
            'sign_count' => $authenticator->getSignCount()
        ];
    }

    /**
     * Verifies the WebAuthn signature.
     * 
     * @param string $signature the base64url encoded signature to verify
     * @param string $authenticator_data the authenticatorData provided by the browser
     * as a binary string
     * @param string $client_data_json the clientDataJSON provided by the browser
     * as a JSON string
     * @param array<string, mixed> $test_public_key the `public_key` value from the
     * stored credentials
     * @return bool true if the signature is valid
     */
    protected function verifySignature(string $signature, string $authenticator_data, string $client_data_json, array $test_public_key): bool {
        $signing_input = $authenticator_data . hash('sha256', $client_data_json, true);

        $set = new KeySet();
        $key = KeyFactory::create($test_public_key['jwk'], 'php');
        $set->add($key);

        if ($key->getKeyType() == \SimpleJWT\Keys\ECKey::KTY) {
            // Under the WebAuthn specification, $signature for ECDSA-based algorithms
            // is encoded as a ASN.1 DER SEQUENCE.  However, SimpleJWT expects
            // this signature to be the raw integers (r, s) concatenated.  Therefore
            // we need to convert the signature into the required format
            $binary = SimpleJWTUtil::base64url_decode($signature);

            $der = new \SimpleJWT\Util\ASN1\DER();
            $seq = $der->decode($binary);
            $r = $seq->getChildAt(0)->getValueAsUIntOctets();
            $s = $seq->getChildAt(1)->getValueAsUIntOctets();

            // Now pad out r and s so that they are $key->getSize() bits long
            $r = str_pad($r, $key->getSize() / 8, "\x00", STR_PAD_LEFT);
            $s = str_pad($s, $key->getSize() / 8, "\x00", STR_PAD_LEFT);

            $signature = SimpleJWTUtil::base64url_encode($r . $s);
        }

        /** @var \SimpleJWT\Crypt\Signature\SignatureAlgorithm $alg */
        $alg = AlgorithmFactory::create($test_public_key['alg']);
        return $alg->verify($signature, $signing_input, $set);
    }

    /**
     * Returns the RP ID for this installation.
     * 
     * The RP ID is generated from the `canonical_base_path` variable.
     * 
     * @return string the RP ID
     */
    protected function getRpId(): string {
        /** @var string $rpId */
        $rpId = parse_url($this->f3->get('config.canonical_base_path'), PHP_URL_HOST);
        return $rpId;
    }

    /**
     * Retrieves saved credentials for a specified user.
     * 
     * The `$use` parameter can be set to return only credentials for a particular
     * use (either `WebAuthnAuthSchemeModule::USE_PASSKEY` or 
     * `WebAuthnAuthSchemeModule::USE_VERIFY`).
     * 
     * The `$include_details` parameter can be set to determine whether
     * additional details (such as the display name and usage information) are
     * returned.  When using the Credentials browser API, `$include_details`
     * should be set to false.
     * 
     * @param User $user the user
     * @param ?string $use filter for a particular use, or null to return all credentials
     * @param bool $include_details whether additional details are included in the result
     * @return array<array<string, mixed>> the credentials
     */
    protected function getSavedCredentials(User $user, ?string $use = null, bool $include_details = false): array {
        if (!$user->exists('webauthn.credentials') || (count($user->get('webauthn.credentials')) == 0))
            return [];

        if ($use == null) {
            $credentials = array_values($user->get('webauthn.credentials'));
        } else {
            $credentials = array_filter(array_values($user->get('webauthn.credentials')), function ($credential) use ($use) {
                return ($credential['use'] == $use);
            });
        }

        return array_map(function($credential) use ($include_details) {
            $result = [
                'id' => $credential['id'],
                'type' => $credential['type']
            ];
            if ($include_details) {
                $result['display_name'] = $credential['display_name'];
                $result['use'] = $credential['use'];
                $result['authenticator'] = $credential['authenticator'];
                $result['activity'] = $credential['activity'];
            }
            return $result;
        }, array_values($credentials)); // array_values() is still needed because array_filter() may leave gaps
    }
}
?>

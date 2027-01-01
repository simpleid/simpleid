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
 */

namespace SimpleID\Protocols\OAuth;

use SimpleID\Crypt\Random;
use SimpleID\Store\Storable;
use SimpleID\Store\StoreManager;

/**
 * A class representing an OAuth authorization code.
 *
 * A new authorization code is created using the {@link create()} static
 * method.
 *
 * An existing authorization code (which may or may not be valid) can be
 * decoded using the {@link decode()} static method.  You should always
 * use the {@link isValid()} method to check whether the authorization code
 * is valid before using it to issue tokens, etc.
 */
class Code implements TokenGrantType, Storable {
    /**
     * Separator between the authorization code and the fully-qualified
     * authorisation ID.
     *
     * @see Authorization
     */
    const CODE_SEPARATOR = '.';

    /** The item type for StoreManager */
    const STORE_ITEM_TYPE = 'code';

    /** @var string */
    private $cid;

    /** @var string */
    private $aid;

    /** @var string */
    private $auth_state;
    
    /** @var string|null */
    private $redirect_uri;

    /** @var array<string> */
    private $scope;

    /** @var int */
    private $expires;

    /** @var array<string, mixed> */
    private $additional;

    /** @var bool */
    private $is_valid = false;

    /**
     * Creates an authorization code.  This is used by this class's static
     * methods to create an instance of this class.
     */
    protected final function __construct() {

    }

    /**
     * Decodes an existing authorization code.
     *
     * Note that this method does not check whether the authorization
     * code is valid issued or has not been revoked.  You should always
     * use the {@link isValid()} method to check the validity of the
     * authorization code before using it to issue tokens.
     *
     * @param string $code the authorization code
     * @return Code|null the authorization code object
     */
    static public function decode($code) {
        $results = self::load($code);
        if ($results == null) {
            $results = new Code();
            list($results->cid, $fqaid) = explode(self::CODE_SEPARATOR, $code, 2);
            list($results->auth_state, $results->aid) = explode(Authorization::AUTH_STATE_SEPARATOR, $fqaid, 2);
            $results->is_valid = false;
        }

        return $results;
    }

    /**
     * Loads an existing authorization code.
     *
     * @param string $code the authorization code
     * @return Code|null the authorization code object
     */
    static protected function load($code) {
        $store = StoreManager::instance();

        if (!$store->exists(static::STORE_ITEM_TYPE, $code)) return null;

        /** @var Code $payload */
        $payload = $store->load(static::STORE_ITEM_TYPE, $code);
        if ($payload->expires < time()) return null;
        $payload->is_valid = true;
        return $payload;
    }

    /**
     * Creates an authorization code.
     *
     * Once the authorization code object has been created, the code can be retrieved using
     * the {@link getCode()} method.
     *
     * @param Authorization $authorization the authorization that wishes to generate
     * this code
     * @param string|null $redirect_uri the redirect_uri parameter in the authorisation request, if
     * present
     * @param array<string>|string $scope the allowed scope - this should be a subset of the scope provided by the
     * authorization
     * @param array<string, mixed> $additional additional data to be stored in the authorization code
     * @return Code the authorization code object
     */
    static public function create($authorization, $redirect_uri, $scope, $additional = []) {
        $code = new Code();
        $rand = new Random();

        $code->cid = $rand->id();
        $code->aid = $authorization->getStoreID();
        $code->auth_state = $authorization->getAuthState();
        $code->redirect_uri = $redirect_uri;
        $code->scope = (!is_array($scope)) ? explode(' ', $scope) : $scope;
        $code->additional = $additional;
        $code->expires = time() + SIMPLEID_INSTANT_TOKEN_EXPIRES_IN;

        StoreManager::instance()->save(static::STORE_ITEM_TYPE, $code, ttl: SIMPLEID_INSTANT_TOKEN_EXPIRES_IN);

        $code->is_valid = true;

        return $code;
    }

    /**
     * Determine whether an authorization code is valid.
     *
     * An authorization code is valid if:
     *
     * - it is created directly by the {@link create()} static method; or
     * - it has been decoded using the {@link decode()} static method, and
     * has been validated by SimpleID.
     *
     * @return bool true if the authorization code is valid
     */
    public function isValid() {
        return $this->is_valid;
    }

    /**
     * Returns the authorization code.
     *
     * @return string the authorization code
     */
    public function getCode() {
        return $this->cid . self::CODE_SEPARATOR . $this->auth_state . Authorization::AUTH_STATE_SEPARATOR . $this->aid;
    }

    /**
     * Returns the OAuth authorization that generated this code.
     *
     * If the authorization has been revoked, or is otherwise invalid, since
     * the authorization code has been issued, this function will return
     * `null`.
     *
     * @return Authorization|null the OAuth authorization or `null`.
     */
    public function getAuthorization() {
        $store = StoreManager::instance();
        /** @var Authorization $authorization */
        $authorization = $store->loadAuth($this->aid);
        if ($authorization == null) return null;
        if ($authorization->getAuthState() != $this->auth_state) return null;
        return $authorization;
    }

    /**
     * Returns the redirect_uri bound to this authorization code.
     *
     * If a `redirect_uri` parameter is present in the authorization request,
     * then the authorization code is bound to that `redirect_uri`.  This
     * redirect_uri, if present, must be checked against the token request
     * before an access token can be issued.
     *
     * If a `redirect_uri` parameter is not present in the authorization request,
     * i.e. the pre-registered redirect URI is used, then this function will
     * return `null`.
     *
     * @return string the redirect URI
     */
    public function getRedirectURI() {
        return $this->redirect_uri;
    }

    /**
     * Returns the scope authorised by this authorization code.  Access tokens
     * issued from this authorization code must have this scope.
     *
     * @return array<string> the scope
     */
    public function getScope() {
        return $this->scope;
    }

    /**
     * Returns additional data associated with this authorization code.
     *
     * @return array<string, mixed> the additional data
     */
    public function getAdditional() {
        return $this->additional;
    }

    /**
     * Deletes the authorization code from the store, rendering it invalid.
     * 
     * @return void
     */
    public function clear() {
        StoreManager::instance()->delete(self::STORE_ITEM_TYPE, $this);
    }

    public function getGrantRef() {
        return substr($this->cid, -9);
    }

    public function getStoreType(): string {
        return self::STORE_ITEM_TYPE;
    }

    public function getStoreID(): string {
        return $this->getCode();
    }

    public function setStoreID($id): void {
        // Does nothing as storeID is set based on other properties
    }

    public function getStoreData(): array {
        return [
            'cid' => $this->cid,
            'aid' => $this->aid,
            'auth_state' => $this->auth_state,
            'redirect_uri' => $this->redirect_uri,
            'scope' => $this->scope,
            'expires' => $this->expires,
            'additional' => $this->additional,
        ];
    }

    public static function fromStoreData(array $data): static {
        $code = new static();
        $code->cid = $data['cid'];
        $code->aid = $data['aid'];
        $code->auth_state = $data['auth_state'];
        $code->redirect_uri = $data['redirect_uri'];
        $code->scope = $data['scope'];
        $code->additional = $data['additional'];
        $code->expires = $data['expires'];

        $code->is_valid = ($data['expires'] >= time());

        return $code;
    }
}

?>
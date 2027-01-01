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

namespace SimpleID\Store;

use SimpleID\Module;
use SimpleID\Store\Filesystem\FilesystemStore;
use SimpleID\Store\Filesystem\StaticYamlStore;
use SimpleID\Models\User;
use SimpleID\Models\Client;

/**
 * A data store module that uses the file system for all of
 * its storage requirements.
 */
class DefaultStoreModule extends Module implements WriteableStoreInterface {
    /** @var array<string, mixed> */
    protected $config;

    /** @var StaticYamlStore */
    protected $identities_store;

    /** @var WriteableStoreInterface */
    protected $writeable_store;

    public function __construct() {
        parent::__construct();
        $this->config = $this->f3->get('config');

        $this->checkConfig();
        $this->identities_store = new StaticYamlStore($this->config['identities_dir']);
        $this->writeable_store = new FilesystemStore($this->config['store_dir']);
    }

    static function init($f3) {
        $f3->route('GET /store/encode/@id [cli]', 'SimpleID\Store\DefaultStoreModule->encodeFileNameCli');
        $f3->route('GET /store/decode/@name [cli]', 'SimpleID\Store\DefaultStoreModule->decodeFileNameCli');
    }

    /** @return void */
    protected function checkConfig() {
        if (!is_dir($this->config['identities_dir'])) {
            $this->logger->log(\Psr\Log\LogLevel::CRITICAL, 'Identities directory not found.');
            $this->f3->error(500, $this->f3->get('intl.store.identity_not_found', 'https://simpleid.org/docs/2/installing/'));
        }

        if (!is_dir($this->config['store_dir']) || !is_writeable($this->config['store_dir'])) {
            $this->logger->log(\Psr\Log\LogLevel::CRITICAL, 'Store directory not found or not writeable.');
            $this->f3->error(500, $this->f3->get('intl.store.store_not_found', 'https://simpleid.org/docs/2/installing/'));
        }
    }

    public function onStoreCollectionEvent(StoreCollectionEvent $event): void {
        $event->addStore($this, 'user', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_DIRECTORY | StoreManager::CAPABILITY_READ);
        $event->addStore($this, 'client', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_ALL);
        $event->addStore($this, 'keyvalue', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_ALL);
    }

    public function find($type, $criteria, $value) {
        switch ($type) {
            case 'client':
                // Not implemented
                return null;
            case 'user':
                return $this->identities_store->find($type, $criteria, $value);
            default:
                return $this->writeable_store->find($type, $criteria, $value);
        }
    }

    public function list($type) {
        switch ($type) {
            case 'client':
                return array_unique(array_merge(
                    $this->identities_store->list($type),
                    $this->writeable_store->list($type)
                ));
            case 'user':
                return $this->identities_store->list($type);
            default:
                return $this->writeable_store->list($type);
        }
    }

    public function exists($type, $id) {
        switch ($type) {
            case 'client':
                return $this->hasClient($id);
            case 'user':
                return $this->identities_store->exists($type, $id);
            default:
                return $this->writeable_store->exists($type, $id);
        }
    }

    public function read($type, $id) {
        switch ($type) {
            case 'client':
                return $this->readClient($id);
            case 'user':
                return $this->readUser($id);
            default:
                return $this->writeable_store->read($type, $id);
        }
    }

    public function write($type, $id, $value, $ttl = null) {
        switch ($type) {
            case 'client':
                $this->writeable_store->write($type, $id, $value, $ttl);
                break;
            case 'user':
                // user settings are written using the keyvalue:write store
                break;
            default:
                $this->writeable_store->write($type, $id, $value, $ttl);
        }

    }

    public function delete($type, $id) {
        switch ($type) {
            default:
                $this->writeable_store->delete($type, $id);
        }
    }

    public function gc() {
        $this->writeable_store->gc();
    }

    /**
     * Loads user data for a specified user name.
     *
     * The user name must exist.  You should check whether the user name exists with
     * the {@link store_user_exists()} function
     *
     * @param string $uid the name of the user to load
     * @return User|null data for the specified user
     */
    protected function readUser($uid) {
        if (!$this->identities_store->isValidItemID($uid) || !$this->exists('user', $uid)) return null;

        /** @var User $user */
        $user = $this->identities_store->read('user', $uid);

        /** @var ?User $user_cfg */
        $user_cfg = $this->writeable_store->read('user_cfg', $uid);

        if ($user_cfg != null) {
            $user->loadData($user_cfg);
        }
        
        return $user;
    }


    /**
     * Returns whether the client name exists in the client store.
     *
     * @param string $cid the name of the client to check
     * @return bool whether the client name exists
     */
    protected function hasClient($cid) {
        if ($this->identities_store->isValidItemID($cid)) {
            if ($this->identities_store->exists('client', $cid)) return true;
            return ($this->writeable_store->exists('client', $cid));
        } else {
            return false;
        }
    }

    /**
     * Loads client data for a specified client name.
     *
     * The client name must exist.  You should check whether the client name exists with
     * the {@link hasClient()} function
     *
     * @param string $cid the name of the client to load
     * @return Client|null data for the specified user
     */
    protected function readClient($cid) {
        if (!$this->identities_store->isValidItemID($cid) || !$this->hasClient($cid)) return null;

        /** @var ?Client $client */
        $client = $this->writeable_store->read('client', $cid);
        if ($client == null) $client = new Client();

        /** @var ?Client $static_client */
        $static_client = $this->identities_store->read('client', $cid);
        if ($static_client != null) {
            $client->loadData($static_client->toArray(), true);
        }
        
        return $client;
    }

    /**
     * Encodes an item ID into a form suitable for use as a file name.
     * 
     * @param \Base $f3
     * @param array<string, string> $params the command line parameters
     * @return void
     */
    public function encodeFileNameCli($f3, $params) {
        print $this->identities_store->encodeFileName($params['id']);
    }

    /**
     * Decodes a file name into an item ID
     * 
     * @param \Base $f3
     * @param array<string, string> $params the command line parameters
     * @return void
     */
    public function decodeFileNameCli($f3, $params): void {
        print $this->identities_store->decodeFileName($params['name']);
    }
}

?>

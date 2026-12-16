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

namespace SimpleID\Store;

use Symfony\Component\Yaml\Yaml;
use SimpleID\Models\User;
use SimpleID\Models\Client;
use SimpleID\Util\Collections\ArrayWrapper;

/**
 * A data store module that uses the file system for all of
 * its storage requirements.
 */
class DefaultStoreModule extends StoreModule implements WriteableStoreInterface {
    /** @var array<string, mixed> */
    protected $config;

    public function __construct() {
        parent::__construct();
        $this->config = $this->f3->get('config');

        $this->checkConfig();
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
        $event->addStore($this, 'user', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_DIRECTORY | StoreManager::CAPABILITY_READ | StoreManager::CAPABILITY_WRITE_OWN | StoreManager::CAPABILITY_WRITE_ANY);
        $event->addStore($this, 'client', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_ALL);
        $event->addStore($this, 'keyvalue', StoreCollectionEvent::FALLBACK_WEIGHT, StoreManager::CAPABILITY_ALL);
    }

    public function find($type, $criteria, $value) {
        switch ($type) {
            case 'client':
                // Not implemented
                return null;
            case 'user':
                return $this->findUser($criteria, $value);
            default:
                return $this->findKeyValue($type, $criteria, $value);
        }
    }

    public function exists($type, $id) {
        switch ($type) {
            case 'client':
                return $this->hasClient($id);
            case 'user':
                return $this->hasUser($id);
            default:
                return $this->hasKeyValue($type, $id);
        }
    }

    public function read($type, $id) {
        switch ($type) {
            case 'client':
                return $this->readClient($id);
            case 'user':
                return $this->readUser($id);
            default:
                return $this->readKeyValue($type, $id);
        }
    }

    public function write($type, $id, $value) {
        switch ($type) {
            case 'client':
                /** @var Client $value */
                $this->writeClient($id, $value);
                break;
            case 'user':
                // user settings are written using the keyvalue:write store
                break;
            default:
                $this->writeKeyValue($type, $id, $value);
        }

    }

    public function delete($type, $id) {
        switch ($type) {
            default:
                $this->deleteKeyValue($type, $id);
        }
    }

    /**
     * Finds a user
     *
     * @param string $criteria the criteria name
     * @param string $value the criteria value
     * @return string|null the item or null if no item is found
     */
    protected function findUser($criteria, $value) {
        $cache = \Cache::instance();
        $index = $cache->get('users_' . rawurldecode($criteria) . '.storeindex');
        if ($index === false) $index = [];
        if (isset($index[$value])) return $index[$value];

        $result = NULL;
        
        $dir = opendir($this->config['identities_dir']);
        if ($dir == false) return null;
        
        while (($file = readdir($dir)) !== false) {
            $filename = $this->config['identities_dir'] . '/' . $file;

            if (is_link($filename) && readlink($filename)) $filename = readlink($filename);
            if (($filename === false) || (filetype($filename) != "file") || (!preg_match('/^(.+)\.user\.yml$/', $file, $matches))) continue;
            
            $uid = $matches[1];
            $test_user = $this->readUser($uid);

            $test_value = $test_user->get($criteria);
        
            if ($test_value !== null) {
                if ($this->equalsOrContainsValue($value, $test_value, $uid, $index))
                    $result = $uid;
            }
        }
            
        closedir($dir);

        $cache->set('users_' . rawurldecode($criteria) . '.storeindex', $index);
        
        return $result;
    }

    /**
     * Returns whether the user name exists in the user store.
     *
     * @param string $uid the name of the user to check
     * @return bool whether the user name exists
     */
    protected function hasUser($uid) {
        if ($this->isValidName($uid)) {
            $identity_file = $this->config['identities_dir'] . "/$uid.user.yml";
            return (file_exists($identity_file));
        } else {
            return false;
        }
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
        if (!$this->isValidName($uid) || !$this->hasUser($uid)) return null;
        
        $identity_file = $this->config['identities_dir'] . "/$uid.user.yml";

        try {
            $data = Yaml::parseFile($identity_file);
        } catch (\Exception $e) {
            $this->logger->log(\Psr\Log\LogLevel::ERROR, 'Cannot read user file ' . $identity_file . ': ' . $e->getMessage());
            throw new \RuntimeException('Cannot read user file ' . $identity_file . ': ' . $e->getMessage());
        }
            
        return new User($data, true);
    }


    /**
     * Returns whether the client name exists in the client store.
     *
     * @param string $cid the name of the client to check
     * @return bool whether the client name exists
     */
    protected function hasClient($cid) {
        if ($this->isValidName($cid)) {
            $client_file = $this->config['identities_dir'] . "/$cid.client.yml";
            if (file_exists($client_file)) return true;

            $store_file = $this->config['store_dir'] . "/$cid.client";
            return (file_exists($store_file));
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
        if (!$this->isValidName($cid) || !$this->hasClient($cid)) return null;

        $store_file = $this->config['store_dir'] . "/$cid.client";
        
        if (file_exists($store_file)) {
            $client = $this->f3->mutex($store_file, function($f3, $store_file) {
                return $f3->unserialize(file_get_contents($store_file));
            }, [ $this->f3, $store_file ]);
        } else {
            $client = new Client();
        }

        $client_file = $this->config['identities_dir'] . "/$cid.client.yml";
        if (file_exists($client_file)) {
            try {
                $data = Yaml::parseFile($client_file);
            } catch (\Exception $e) {
                $this->logger->log(\Psr\Log\LogLevel::ERROR, 'Cannot read client file ' . $client_file . ' :' . $e->getMessage());
                throw new \RuntimeException('Cannot read client file ' . $client_file . ' :' . $e->getMessage());
            }

            if ($data != null) $client->loadData($data, true);
        }

        $client->cid = $cid;
        
        return $client;
    }

    /**
     * Saves client data for a specific client name.
     *
     * This data is stored in the client store file.
     *
     * @param string $cid the name of the client
     * @param Client $client the data to save
     * @return void
     */
    protected function writeClient($cid, $client) {
        if (!$this->isValidName($cid)) {
            throw new \UnexpectedValueException("Invalid client name for filesystem store");
        }
        
        $store_file = $this->config['store_dir'] . "/$cid.client";
        $this->f3->mutex($store_file, function($f3, $store_file, $client) {
            $file = fopen($store_file, 'w');
            if ($file == false) return;
            fwrite($file, $f3->serialize($client));
            fclose($file);
        }, [ $this->f3, $store_file, $client ]);
    }

    /**
     * Finds a key-value item based on its value
     *
     * @param string $type the item type
     * @param string $criteria the criteria name
     * @param string $value the criteria value
     * @return string|null the item ID or null if no item is found
     */
    protected function findKeyValue($type, $criteria, $value) {
        $cache = \Cache::instance();
        $index = $cache->get($type . '_' . rawurldecode($criteria) . '.storeindex');
        if ($index === false) $index = [];
        //if (isset($index[$value])) return $index[$value];

        $result = NULL;
        
        $dir = opendir($this->config['store_dir']);
        if ($dir == false) return null;
        
        while (($file = readdir($dir)) !== false) {
            $filename = $this->config['store_dir'] . '/' . $file;

            if (is_link($filename) && readlink($filename)) $filename = readlink($filename);
            if (($filename === false) || (filetype($filename) != "file") || (!preg_match('/^(.+)\.' . preg_quote($type, '/') . '$/', $file, $matches))) continue;
            
            $name = $matches[1];
            $test = $this->readKeyValue($type, $name);

            if ($test instanceof ArrayWrapper) {
                $test_value = $test->get($criteria);
            } elseif (is_array($test)) {
                $test_value = (new ArrayWrapper())->get($criteria);
            } else {
                $test_value = $test;
            }
        
            if ($test_value !== null) {
                if ($this->equalsOrContainsValue($value, $test_value, $name, $index))
                    $result = $name;
            }
        }
            
        closedir($dir);

        $cache->set($type . '_' . rawurldecode($criteria) . '.storeindex', $index);
        
        return $result;
    }

    /**
     * Returns whether a key-value item exists.
     *
     * @param string $type the item type
     * @param string $name the name of the key-value item to return
     * @return bool the value of the key-value item
     *
     */
    protected function hasKeyValue($type, $name) {
        $file = $this->getKeyValueFile($type, $name);
        return file_exists($file);
    }


    /**
     * Loads a key-value item.
     *
     * @param string $type the item type
     * @param string $name the name of the key-value item to return
     * @return mixed the value of the key-value item
     *
     */
    protected function readKeyValue($type, $name) {
        if (!$this->isValidName($name) || !$this->hasKeyValue($type, $name)) return null;
        $file = $this->getKeyValueFile($type, $name);
        return $this->f3->mutex($file, function($f3, $file) {
            return $f3->unserialize(file_get_contents($file));
        }, [ $this->f3, $file ]);
        
    }

    /**
     * Saves a key-value item.
     *
     * @param string $type the item type
     * @param string $name the name of the key-value item to save
     * @param mixed $value the value of the key-value item
     * @return void
     */
    protected function writeKeyValue($type, $name, $value) {
        if (!$this->isValidName($name . '.' . $type)) {
            throw new \UnexpectedValueException("Invalid name for filesystem store");
        }

        $file = $this->getKeyValueFile($type, $name);
        $this->f3->mutex($file, function($f3, $file, $value) {
            file_put_contents($file, $f3->serialize($value), LOCK_EX);
        }, [ $this->f3, $file, $value ]);
    }

    /**
     * Deletes a key-value item.
     *
     * @param string $type the item type
     * @param string $name the name of the setting to delete
     * @return void
     */
    protected function deleteKeyValue($type, $name) {
        if (!$this->isValidName($name . '.' . $type)) {
            throw new \UnexpectedValueException("Invalid name for filesystem store");
        }

        $file = $this->getKeyValueFile($type, $name);
        $this->f3->mutex($file, function() use ($file) { unlink($file); });
    }

    /**
     * Determines whether a name is a valid name for use with this store.
     *
     * For file system storage, a name is not valid if it contains either a
     * directory separator (i.e. / or \).
     *
     * @param string $name the name to check
     * @return boolean whether the name is valid for use with this store 
     */
    protected function isValidName($name) {
        return (preg_match('!\A[^/\\\\]+\z!', $name) != false);
    }

    /**
     * @param string $type
     * @param string $name
     * @return string
     */
    private function getKeyValueFile($type, $name) {
        $name = str_replace('%7E', '~', rawurlencode($name));
        if (preg_match('/^\.+$/', $name)) $name = str_replace('.', '%2E', $name);
        return $this->config['store_dir'] . '/' . $name . '.' . $type;
    }
}

?>

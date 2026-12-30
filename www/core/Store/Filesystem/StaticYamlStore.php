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

namespace SimpleID\Store\Filesystem;

use Symfony\Component\Yaml\Yaml;
use SimpleID\Store\StoreException;
use SimpleID\Models\User;
use SimpleID\Models\Client;

/**
 * A data store module that uses the file system for all of
 * its storage requirements.
 */
class StaticYamlStore extends AbstractFilesystemStore {
    public function find($type, $criteria, $value) {
        switch ($type) {
            case 'client':
                // Not implemented
                return null;
            case 'user':
                return $this->findUser($criteria, $value);
            default:
                return null;
        }
    }

    public function list($type) {
        switch ($type) {
            case 'client':
            case 'user':
                return $this->listIDs('.' . $type . '.yml');

            default:
                return [];
        }
    }

    public function exists($type, $id) {
        switch ($type) {
            case 'client':
                return $this->hasClient($id);
            case 'user':
                return $this->hasUser($id);
            default:
                return false;
        }
    }

    public function read($type, $id) {
        switch ($type) {
            case 'client':
                return $this->readClient($id);
            case 'user':
                return $this->readUser($id);
            default:
                return null;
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
        $index = $cache->get('users_' . $this->encodeFileName($criteria) . '.storeindex');
        if ($index === false) $index = [];
        if (isset($index[$value])) return $index[$value];

        $result = NULL;
        
        $dir = opendir($this->dir);
        if ($dir == false) return null;
        
        while (($file = readdir($dir)) !== false) {
            $filename = $this->dir . '/' . $file;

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

        $cache->set('users_' . $this->encodeFileName($criteria) . '.storeindex', $index);
        
        return $result;
    }

    /**
     * Returns whether the user name exists in the user store.
     *
     * @param string $uid the name of the user to check
     * @return bool whether the user name exists
     */
    protected function hasUser($uid) {
        if ($this->isValidItemID($uid)) {
            $identity_file = $this->getItemFileName('user', $uid);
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
        if (!$this->isValidItemID($uid) || !$this->hasUser($uid)) return null;
        
        $identity_file = $this->getItemFileName('user', $uid);

        try {
            $data = Yaml::parseFile($identity_file);
        } catch (\Exception $e) {
            throw new StoreException('Cannot read user file ' . $identity_file . ': ' . $e->getMessage());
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
        if ($this->isValidItemID($cid)) {
            $client_file = $this->getItemFileName('client', $cid);
            return (file_exists($client_file));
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
        if (!$this->isValidItemID($cid) || !$this->hasClient($cid)) return null;

        $client_file = $this->getItemFileName('client', $cid);
        $client = new Client();

        if (file_exists($client_file)) {
            try {
                $data = Yaml::parseFile($client_file);
            } catch (\Exception $e) {
                throw new StoreException('Cannot read client file ' . $client_file . ' :' . $e->getMessage());
            }

            if ($data != null) $client->loadData($data, true);
        }

        $client->cid = $cid;
        
        return $client;
    }

    /**
     * Returns the name of the storage file corresponding to the specified item
     * type and ID.
     * 
     * @param string $type the item type
     * @param string $id the item ID
     * @return string the file path, including the directory
     */
    protected function getItemFileName(string $type, string $id): string {
        $name = $this->encodeFileName($id);
        return $this->dir . '/' . $name . '.' . $type . '.yml';
    }
}

?>

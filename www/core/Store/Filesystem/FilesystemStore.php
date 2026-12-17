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

use \Base;
use SimpleID\Store\WriteableStoreInterface;
use SimpleID\Models\Client;
use SimpleID\Util\Collections\ArrayWrapper;

/**
 * A data store module that uses the file system for all of
 * its storage requirements.
 */
class FilesystemStore extends AbstractFilesystemStore implements WriteableStoreInterface {
    public function find($type, $criteria, $value) {
        switch ($type) {
            case 'client':
                // Not implemented
                return null;
            case 'user':
                return null;
            default:
                return $this->findKeyValue($type, $criteria, $value);
        }
    }

    public function exists($type, $id) {
        switch ($type) {
            case 'client':
                return $this->hasClient($id);
            case 'user':
                return false;
            default:
                return $this->hasKeyValue($type, $id);
        }
    }

    public function read($type, $id) {
        switch ($type) {
            case 'client':
                return $this->readClient($id);
            case 'user':
                return null;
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
     * Returns whether the client name exists in the client store.
     *
     * @param string $cid the name of the client to check
     * @return bool whether the client name exists
     */
    protected function hasClient($cid) {
        if ($this->isValidName($cid)) {
            $store_file = $this->dir . "/$cid.client";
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

        $f3 = Base::instance();
        $store_file = $this->dir . "/$cid.client";
        
        if (file_exists($store_file)) {
            $client = $f3->mutex($store_file, function($f3, $store_file) {
                return $f3->unserialize(file_get_contents($store_file));
            }, [ $f3, $store_file ]);
        } else {
            $client = null;
        }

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
        
        $f3 = Base::instance();
        $store_file = $this->dir . "/$cid.client";
        $f3->mutex($store_file, function($f3, $store_file, $client) {
            $file = fopen($store_file, 'w');
            if ($file == false) return;
            fwrite($file, $f3->serialize($client));
            fclose($file);
        }, [ $f3, $store_file, $client ]);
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
        
        $dir = opendir($this->dir);
        if ($dir == false) return null;
        
        while (($file = readdir($dir)) !== false) {
            $filename = $this->dir . '/' . $file;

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

        $f3 = Base::instance();
        $file = $this->getKeyValueFile($type, $name);

        return $f3->mutex($file, function($f3, $file) {
            return $f3->unserialize(file_get_contents($file));
        }, [ $f3, $file ]);
        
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

        $f3 = Base::instance();
        $file = $this->getKeyValueFile($type, $name);

        $f3->mutex($file, function($f3, $file, $value) {
            file_put_contents($file, $f3->serialize($value), LOCK_EX);
        }, [ $f3, $file, $value ]);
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

        $f3 = Base::instance();
        $file = $this->getKeyValueFile($type, $name);

        $f3->mutex($file, function() use ($file) { unlink($file); });
    }

    /**
     * @param string $type
     * @param string $name
     * @return string
     */
    private function getKeyValueFile($type, $name) {
        $name = str_replace('%7E', '~', rawurlencode($name));
        if (preg_match('/^\.+$/', $name)) $name = str_replace('.', '%2E', $name);
        return $this->dir . '/' . $name . '.' . $type;
    }
}

?>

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
use Psr\Log\LogLevel;
use SimpleID\Crypt\SecureString;
use SimpleID\Store\ItemExpiredException;
use SimpleID\Store\StoreException;
use SimpleID\Store\Serializer;
use SimpleID\Store\StoreManager;
use SimpleID\Store\WriteableStoreInterface;
use SimpleID\Util\Collections\ArrayWrapper;

/**
 * A store which keeps each item in a file under a directory on the file
 * system.
 *
 * Each item is kept in a file named `<id>.<type>`, as a JSON
 * document (see {@link StoreSerializer}).
 *
 * A file which is not a valid JSON store document is renamed aside (see
 * {@link quarantine()}) and read as if it does not exist.
 *
 * Files written by older versions of SimpleID, which contain PHP-serialised
 * data, are imported when they are first read.  The data are read safely
 * (see {@link LegacyStoreReader}), written back as a JSON document, and only
 * then returned.  A legacy file which cannot be imported is left unchanged
 * and read as if it does not exist.
 */
class FilesystemStore extends AbstractFilesystemStore implements WriteableStoreInterface {

    /** Inserted before the timestamp in the name given to a store file which cannot be read */
    private const CORRUPT_SUFFIX = '.corrupt.';

    /** Mode of store files */
    private const FILE_MODE = 0600;

    public function find($type, $criteria, $value) {
        switch ($type) {
            case 'client':
                // Not implemented
                return null;
            default:
                return $this->findKeyValue($type, $criteria, $value);
        }
    }

    public function exists($type, $id) {
        switch ($type) {
            case 'user':
                // User identity data are not stored in this store
                return false;
            default:
                return ($this->readValue($type, $id) != null);
        }
    }

    public function read($type, $id) {
        switch ($type) {
            case 'user':
                // User identity data are not stored in this store
                return null;
            default:
                return $this->readValue($type, $id);
        }

    }

    public function write($type, $id, $value, $ttl = null) {
        switch ($type) {
            case 'user':
                // user settings are written using the user_cfg item type
                break;
            default:
                $this->writeItem($type, $id, $value, $ttl);
        }
    }

    public function delete($type, $id) {
        $this->deleteItem($type, $id);
    }

    public function gc() {
        // We use StoreManager so we can take advantage of the cache

        /** @var ?array<string> $expirable_types */
        $expirable_types = StoreManager::instance()->getSetting('expirable_types');
        if (($expirable_types == null) || (count($expirable_types) == 0)) return;

        $files = array_values(array_diff(scandir($this->dir), [ '.', '..' ]));

        foreach ($files as $file) {
            foreach ($expirable_types as $type) {
                if (str_ends_with($file, '.' . $type)) {
                    // Reading them automatically garbage collects.
                    $id = rawurldecode($file);
                    try {
                        $this->readValue($type, $id);
                    } finally {
                        // No need to process any other $type
                        break;
                    }
                }
            }
        }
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

        $result = NULL;
        
        $dir = opendir($this->dir);
        if ($dir == false) return null;
        
        while (($file = readdir($dir)) !== false) {
            $filename = $this->dir . '/' . $file;

            if (is_link($filename) && readlink($filename)) $filename = readlink($filename);
            if (($filename === false) || (filetype($filename) != "file") || (!preg_match('/^(.+)\.' . preg_quote($type, '/') . '$/', $file, $matches))) continue;
            
            // File names are the item identifier, percent-encoded (see getKeyValueFile())
            $name = rawurldecode($matches[1]);
            $test = $this->readValue($type, $name);

            if ($test instanceof ArrayWrapper) {
                $test_value = $test->get($criteria);
            } elseif (is_array($test)) {
                $test_value = (new ArrayWrapper($test))->get($criteria);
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
     * Reads the value stored for an item.
     *
     * If the item is stored in the legacy PHP serialisation format, it is
     * imported (see {@link importLegacy()}).  If the item was written under an
     * earlier version of the data layout, it is migrated and the migrated
     * document is written back.
     *
     * @param string $type the item type
     * @param string $id the item ID
     * @param bool $quarantine whether to rename any file that cannot be read
     * @return mixed the value, or null if the item does not exist or cannot be read
     * @throws StoreException if the item was written using a later version of the
     * data layout than this version of SimpleID understands
     */
    protected function readValue(string $type, string $id, bool $quarantine = true): mixed {
        if (!$this->isValidName($id . '.' . $type)) return null;

        $file = $this->getKeyValueFile($type, $id);
        if (!is_file($file)) return null;

        $raw = file_get_contents($file);
        if ($raw === false) {
            $this->logger->log(LogLevel::ERROR, 'Cannot read store file ' . $file);
            return null;
        }

        if ($raw[0] != '{') {
            // Not a JSON document, possibly in legacy serialisation format

            if ($type == 'setting')
                return $this->readLegacySetting($type, $id, $file, $raw);

            $error_message = "Cannot read store as it is in an old file format: $file. Please run the upgrade script to update to JSON format.";
            $this->logger->log(LogLevel::ERROR, $error_message);
            throw new StoreException($error_message);
        }

        $serializer = Serializer::instance();

        try {
            $document = $serializer->parse($type, $raw);
        } catch (ItemExpiredException $e) {
            $this->deleteItem($type, $id);
            return null;
        } catch (\JsonException | StoreException $e) {
            if ($quarantine) $this->quarantine($file, $e->getMessage());
            return null;
        }

        $migrated = $serializer->needsMigration($type, $document);
        if ($migrated) $document = $serializer->migrate($type, $document);

        try {
            $value = $serializer->hydrate($type, $document);
        } catch (StoreException $e) {
            $this->quarantine($file, $e->getMessage());
            return null;
        }

        if ($migrated) {
            try {
                $this->rawWrite($file, json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            } catch (StoreException $e) {
                $this->logger->log(LogLevel::WARNING, 'Cannot update store file ' . $file . ': ' . $e->getMessage());
            }
        }

        return $value;
    }

    /**
     * Writes the value of an item.
     *
     * @param string $type the item type
     * @param string $id the item ID
     * @param mixed $value the value to store
     * @return void
     * @throws StoreException if the value cannot be written
     */
    protected function writeItem(string $type, string $id, mixed $value, ?int $ttl = null): void {
        if (!$this->isValidName($id . '.' . $type)) {
            throw new \UnexpectedValueException("Invalid name for filesystem store");
        }

        $f3 = Base::instance();
        $file = $this->getKeyValueFile($type, $id);

        if ($ttl != null) {
            // We use StoreManager so we can take advantage of the cache

            /** @var ?array<string> $expirable_types */
            $expirable_types = StoreManager::instance()->getSetting('expirable_types');
            if ($expirable_types == null) $expirable_types = [];

            if (!in_array($type, $expirable_types)) {
                $expirable_types[] = $type;
                StoreManager::instance()->setSetting('expirable_types', $expirable_types);
            }
        }

        $this->rawWrite($file, Serializer::instance()->encode($type, $id, $value, $ttl));
    }

    /**
     * Deletes an item.
     *
     * @param string $type the item type
     * @param string $id the item ID
     * @return void
     * @throws StoreException if the item cannot be deleted
     */
    protected function deleteItem(string $type, string $id): void {
        if (!$this->isValidName($id . '.' . $type)) {
            throw new \UnexpectedValueException("Invalid name for filesystem store");
        }

        $f3 = Base::instance();
        $file = $this->getKeyValueFile($type, $id);

        $f3->mutex($file, function() use ($file) {
            if (is_file($file) && !@unlink($file)) throw new StoreException('Cannot delete store file ' . $file);
        });
    }

    /**
     * Reads a setting stored in the legacy PHP serialisation format.
     * 
     * Only plain PHP values and {@link SecureString} objects are read. All other
     * PHP objects cannot be read and will throw a StoreException.
     * 
     * If the value is read successfully, it is converted to JSON and written
     * back to the same file.
     *
     * @param string $type the item type
     * @param string $id the item ID
     * @param string $file the path of the store file
     * @param string $raw the contents of the store file
     * @return mixed the value, or null if the data cannot be imported
     * @throw StoreException if the item cannot be converted
     */
    protected function readLegacySetting(string $type, string $id, string $file, string $raw): mixed {
        if (!str_starts_with($raw, 'a:') && !str_starts_with($raw, 's:') && !str_starts_with($raw, 'i:') && !str_starts_with($raw, 'O:27:"SimpleID\Crypt\SecureString":')) {
            $error_message = "Cannot read store as it is in an old file format: $file. Please run the upgrade script to update to JSON format.";
            $this->logger->log(LogLevel::ERROR, $error_message);
            throw new StoreException($error_message);
        }

        $serializer = Serializer::instance();

        try {
            $value = unserialize($raw, ['allowed_classes' => [SecureString::class]]);
            $json = $serializer->encode($type, $id, $value);
            $value = $serializer->hydrate($type, $serializer->parse($type, $json));
        } catch (StoreException $e) {
            $this->logger->log(LogLevel::ERROR, 'Cannot import legacy store file ' . $file . ': ' . $e->getMessage() . '.  The file has been left unchanged.');
            return null;
        }

        try {
            copy($file, $file . '.converted');
            $this->rawWrite($file, $json);
        } catch (StoreException $e) {
            $this->logger->log(LogLevel::WARNING, 'Cannot update store file ' . $file . ': ' . $e->getMessage());
        }
        $this->logger->log(LogLevel::NOTICE, 'Imported legacy store file ' . $file);

        return $value;
    }

    /**
     * Moves a store file which cannot be read aside, so that it is not read
     * again.  The file is never deleted.
     *
     * @param string $file the path of the store file
     * @param string $reason why the file cannot be read
     * @return void
     */
    protected function quarantine(string $file, string $reason): void {
        $target = $file . self::CORRUPT_SUFFIX . gmdate('Y-m-d\THis\Z');

        if (@rename($file, $target)) {
            $this->logger->log(LogLevel::CRITICAL, 'Store file ' . $file . ' cannot be read and has been renamed to ' . $target . ': ' . $reason);
        } else {
            $this->logger->log(LogLevel::CRITICAL, 'Store file ' . $file . ' cannot be read and cannot be renamed aside: ' . $reason);
        }
    }

    /**
     * Writes a file with a lock using FatFree Framework's mutex function.
     *
     * @param string $file the path of the store file
     * @param string $contents the file contents to write
     * @return void
     * @throws StoreException if the value cannot be written
     */
    protected function rawWrite(string $file, string $contents): void {
        $f3 = Base::instance();
        
        $f3->mutex($file, function() use ($file, $contents) {
            if (file_put_contents($file, $contents, LOCK_EX) != strlen($contents))
                throw new StoreException('Cannot write file: ' . $file);
            @chmod($file, self::FILE_MODE);
        });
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

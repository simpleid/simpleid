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

namespace SimpleID\Store\Filesystem;

use \Base;
use SimpleID\Store\StoreCollectionEvent;
use SimpleID\Store\StoreInterface;

/**
 * A data store module that uses the file system for all of
 * its storage requirements.
 */
abstract class AbstractFilesystemStore implements StoreInterface {
    /** @var string */
    protected $dir;

    /** @var \Psr\Log\LoggerInterface */
    protected $logger;

    public function __construct(string $dir) {
        $this->dir = $dir;
        $this->logger = Base::instance()->get('logger');
    }

    public function onStoreCollectionEvent(StoreCollectionEvent $event): void {
    }

    /**
     * Determines whether a name is a valid name for use with this store.
     *
     * For file system storage, a name is not valid if it contains either a
     * directory separator (i.e. / or \).
     * 
     * Note that a valid name does not
     *
     * @param string $name the name to check
     * @return boolean whether the name is valid for use with this store 
     */
    public function isValidItemID($name) {
        return (preg_match('!\A[^/\\\\]+\z!', $name) != false);
    }

    /**
     * Encodes an item ID into a form suitable for use as a file name.
     * 
     * @param string $id the ID to encode
     * @return string the encoded file name
     */
    public function encodeFileName(string $id): string {
        $name = str_replace('%7E', '~', rawurlencode($id));
        if (preg_match('/^\.+$/', $name)) $name = str_replace('.', '%2E', $name);
        return $name;
    }

    /**
     * Decodes a file name into an item ID
     * 
     * @param string $name the file name to decode
     * @return string the item ID
     */
    public function decodeFileName(string $name): string {
        return rawurldecode($name);
    }

    /**
     * List the store IDs with file names containing the specified suffix.
     * 
     * @param string $suffix the suffix (including the dot) to search
     * @return array<string> an array of IDs whose file name ends with the specified suffix
     */
    protected function listIDs(string $suffix): array {
        $scan = scandir($this->dir);
        if ($scan === false) return [];

        $filenames = array_values(array_filter($scan, fn($file) => str_ends_with($file, $suffix)));
        return array_map(fn($file) => rawurldecode(basename($file, $suffix)), $filenames);
    }

    /**
     * Returns whether $haystack contains or equals to $needle.
     * 
     * If $haystack is a scalar, then this function returns whether $needle equals
     * $haystack.
     * 
     * If $haystack is a list (i.e. an array of sequential integer keys), this
     * function returns whether a value of $haystack contains $needle.
     * 
     * If $haystack is an associative array, this function contains whether a key
     * of $haystack contains $needle.
     * 
     * @param mixed $needle the value to find
     * @param mixed $haystack the item to search for the value
     * @param ?string $id the id to save cache information in
     * @param array<mixed, mixed> &$index cache
     */
    protected function equalsOrContainsValue($needle, $haystack, $id, &$index): bool {
        $found = false;

        if (is_array($haystack)) {
            if (array_is_list($haystack)) {
                $found = in_array($needle, $haystack);
            } else {
                $found = in_array($needle, array_keys($haystack));
            }

        } else {
            if (trim($haystack) != '') {
                $found = ($haystack == $needle);
            }
        }

        if ($found && ($id != null)) $index[$needle] = $id;

        return $found;
    }

    /**
     * Returns the name of the storage file corresponding to the specified item
     * type and ID.
     * 
     * @param string $type the item type
     * @param string $id the item ID
     * @return string the file path, including the directory
     */
    abstract protected function getItemFileName(string $type, string $id): string;
}

?>

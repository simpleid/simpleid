<?php
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2026-2027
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

namespace SimpleID\Util\Collections;

use \BadMethodCallException;
use \InvalidArgumentException;
use \RecursiveArrayIterator;
use \RecursiveIteratorIterator;

/**
 * An extension to ArrayWrapper that tracks the read-only status of
 * invididual keys.
 * 
 * This class can be used if an array comes from multiple sources, one
 * of which is read only. Guards are added to write functions (such
 * as `set`) so that keys that come from a read-only source cannot be
 * written.
 */
class MultiSourceArrayWrapper extends ArrayWrapper {
    /** @var array<mixed> the underlying array */
    protected $readonly = [];

    /**
     * Creates a new MultiSourceArrayWrapper over an underlying array
     *
     * @param array<mixed> $container the underlying array
     * @param bool $readonly whether to mark the data is readonly
     */
    public function __construct(array $container = [], bool $readonly = false) {
        parent::__construct($container);
        $this->readonly = $this->arrayMapRecursive(function($item) use ($readonly): bool { return $readonly; }, $container);
    }

    /**
     * Returns whether the contents of the FatFree-like path expression
     * comes from a read-only source
     *
     * @param string $path the path
     * @param ?bool $default what to return if the path is not found
     * @return ?bool whether the contents are read-only, or $default if the
     * path is not found
     * @throws \InvalidArgumentException if $path is empty
     */
    public function isReadOnly(string $path, ?bool $default = null): ?bool {
        $value = $this->readOnlyRef($path);
        return (is_null($value)) ? $default : $value;
    }

    /**
     * @return array<string>
     */
    public function getReadOnlyPaths(): array {
        $result = [];

        $it = new RecursiveIteratorIterator(
            new RecursiveArrayIterator($this->readonly, RecursiveArrayIterator::CHILD_ARRAYS_ONLY),
            RecursiveIteratorIterator::LEAVES_ONLY
        );
        foreach ($it as $readonly) {
            $keys = [];
            // Loop through each depth level to collect the parent keys
            for ($depth = 0; $depth <= $it->getDepth(); $depth++) {
                $keys[] = $it->getSubIterator($depth)->key();
            }

            $keys = array_map(function($x) { return (strpos($x, '.') === false) ? $x : "[$x]"; }, $keys);            
            if ($readonly) $result[] = implode('.', $keys);
        }

        return $result;
    }

    /**
     * Loads data from an array or another ArrayWrapper, replacing existing data.
     *
     * This data is typically read from another source
     *
     * @param array<mixed>|ArrayWrapper $data the data
     * @param bool $readonly whether to mark the data is readonly
     * @param bool $throw_on_readonly whether to throw a {@link ReadOnlyException} if
     * the incoming data conflicts with existing read-only data
     * @return void
     * @throws ReadOnlyException if `$throw_on_readonly` is true and the incoming data
     * conflicts with existing read-only data
     */
    public function loadData(array|ArrayWrapper $data, bool $readonly = false, bool $throw_on_readonly = false) {
        if ($data instanceof ArrayWrapper) {
            if ($data instanceof MultiSourceArrayWrapper) {
                $readonly_array = $data->readonly;
                $data = $data->container;
            } else {
                $readonly_array = $this->arrayMapRecursive(function($item) use ($readonly): bool { return $readonly; }, $data->container);
                $data = $data->container;
            }
        } else {
            $readonly_array = $this->arrayMapRecursive(function($item) use ($readonly): bool { return $readonly; }, $data);
        }

        $this->mergeData($this->container, $this->readonly, $data, $readonly_array, $throw_on_readonly);
    }

    /**
     * Recursively merges data and read-only flags into a container and its
     * corresponding read-only map.
     *
     * For each key in `$data`:
     *
     * 1. If the key already exists in `$container` and is marked as read-only in
     *    `$readonly`, then the existing data prevails.  This also applies where the
     *    existing value is a subtree containing read-only leaves and the incoming
     *    value would replace that subtree wholesale (a scalar, or a list including an
     *    empty array).  If `$throw_on_readonly` is true, a {@link ReadOnlyException}
     *    is thrown; otherwise the key is ignored.
     * 2. If the value is a scalar or a list, it replaces the value in `$container`,
     *    and its read-only flag is set from `$readonly_array`.
     * 3. Otherwise (the value is an associative array), the merge is applied
     *    recursively to the corresponding key.
     *
     * @param array<mixed> &$container the container to merge into
     * @param array<mixed> &$readonly the read-only map to merge into
     * @param array<mixed> $data the data to merge
     * @param array<mixed> $readonly_array the read-only flags corresponding to `$data`
     * @param bool $throw_on_readonly whether to throw if existing data is read-only
     * @param string $path the path to the current level, used for exception messages
     * @return void
     * @throws ReadOnlyException if an attempt is made to overwrite read-only data and
     * `$throw_on_readonly` is true
     */
    protected function mergeData(array &$container, array &$readonly, array $data, array $readonly_array, bool $throw_on_readonly, string $path = '') {
        foreach ($data as $key => $value) {
            $key_segment = (strpos($key, '.') === false) ? $key : "[$key]";
            $key_path = ($path === '') ? (string) $key_segment : $path . '.' . $key_segment;

            // 1. Existing read-only data prevails over the incoming data.  This also
            //    blocks replacing a subtree that contains read-only leaves with a
            //    scalar or a list (including an empty array).
            $existing_read_only = $readonly[$key] ?? null;
            if (array_key_exists($key, $container) && (
                ($existing_read_only === true) ||
                (is_array($existing_read_only) && (!is_array($value) || array_is_list($value)) && $this->hasReadOnlyKeys($existing_read_only))
            )) {
                if ($throw_on_readonly) {
                    throw new ReadOnlyException($key_path . ' is a read-only property');
                }
                continue;
            }

            $read_only = $readonly_array[$key] ?? false;

            // 2. Scalars and lists replace the existing value
            if (!is_array($value) || array_is_list($value)) {
                $container[$key] = $value;
                $readonly[$key] = (bool) $read_only;
                continue;
            }

            // 3. Associative arrays are merged recursively
            if (!isset($container[$key]) || !is_array($container[$key])) {
                $container[$key] = [];
            }
            if (!isset($readonly[$key]) || !is_array($readonly[$key])) {
                $readonly[$key] = [];
            }

            $this->mergeData(
                $container[$key],
                $readonly[$key],
                $value,
                is_array($read_only) ? $read_only : [],
                $throw_on_readonly,
                $key_path
            );
        }
    }

    /**
     * Determines whether a read-only map (or a subtree of one) contains any
     * read-only leaves.
     *
     * @param array<mixed> $readonly the read-only map to test
     * @return bool true if at least one leaf is read-only
     */
    protected function hasReadOnlyKeys(array $readonly): bool {
        foreach ($readonly as $value) {
            if ($value === true) return true;
            if (is_array($value) && $this->hasReadOnlyKeys($value)) return true;
        }
        return false;
    }


    /**
     * Returns this object as an array.
     *
     * @param bool $include_read_only whether to include read-only keys
     * in the returned array
     * @return array<mixed>
     */
    public function toArray(bool $include_read_only = true) {
        if ($include_read_only) return parent::toArray();

        return $this->filterReadOnly($this->container, $this->readonly);
    }

    /**
     * Recursively filters out read-only keys from a container.
     *
     * A key is filtered out if its corresponding entry in the read-only map is
     * `true`, or if it is a nested array containing read-only keys.
     *
     * @param array<mixed> $container the container to filter
     * @param array<mixed> $readonly the read-only map corresponding to `$container`
     * @return array<mixed> the filtered container
     */
    protected function filterReadOnly(array $container, array $readonly): array {
        $result = [];

        foreach ($container as $key => $value) {
            $read_only = $readonly[$key] ?? false;

            // Read-only leaf: omit the key entirely
            if ($read_only === true) continue;

            // Recurse into associative arrays that carry a read-only map
            if (is_array($read_only) && is_array($value) && !array_is_list($value)) {
                $recurse_result = $this->filterReadOnly($value, $read_only);
                if (count($recurse_result) > 0) $result[$key] = $recurse_result;
                continue;
            }

            $result[$key] = $value;
        }

        return $result;
    }

    /**
     * Implementation of ArrayAccess
     */
    public function offsetSet($offset, $value): void {
        if (!is_null($offset) && array_key_exists($offset, $this->readonly) && $this->readonly[$offset]) {
            throw new ReadOnlyException($offset . ' is a read-only property');
        }
        $this->readonly[$offset] = false;
        parent::offsetSet($offset, $value);
    }

    /**
     * Implementation of ArrayAccess
     */
    public function offsetUnset($offset): void {
        if (array_key_exists($offset, $this->readonly) && $this->readonly[$offset]) {
            throw new ReadOnlyException($offset . ' is a read-only property');
        }
        unset($this->readonly[$offset]);
        parent::offsetUnset($offset);
    }

    /**
     * {@inheritdoc}
     * 
     * @throws ReadOnlyException if the property is read-only
     * @deprecated 2.0 This should not be used where possible
     */
    public function __set(string $name, mixed $value): void {
        /* Because this is only used by Fat-Free Framework for escaping the contents
         * of the hive (when an object of this class is set as a hive variable),
         * we do not need to guard for read-only properties, as this instance will
         * be discarded once escaping is complete.
         */
        parent::__set($name, $value);
    }

    /**
     * {@inheritdoc}
     */
    public function set(string $path, $value) {
        if ($this->isReadOnly($path, false) === true) {
            throw new ReadOnlyException($path . ' is a read-only property');
        }
        $readOnlyRef = &$this->readOnlyRef($path);
        $readOnlyRef = false;
        parent::set($path, $value);
    }

    /**
     * {@inheritdoc}
     */
    public function append(string $path, $value) {
        if ($this->isReadOnly($path, false) === true) {
            throw new ReadOnlyException($path . ' is a read-only property');
        }
        $readOnlyRef = &$this->readOnlyRef($path);
        $readOnlyRef = false;
        parent::append($path, $value);
    }

    /**
     * {@inheritdoc}
     */
    public function unset(string $path) {
        if ($this->isReadOnly($path, false) === true) {
            throw new ReadOnlyException($path . ' is a read-only property');
        }
        
        $parts = $this->splitPath($path);

        if (count($parts) == 1) {
            unset($this->readonly[$path]);
            return;
        }

        $key = array_pop($parts);
        if (array_pop($parts) == self::OBJECT_SEP) {
            $ref = &$this->readOnlyRef($path, 2);
            unset($ref->$key);
        } else {
            $ref = &$this->readOnlyRef($path, 1);
            unset($ref[$key]);
        }

        parent::unset($path);
    }

    /**
     * Disallowed as references cannot enforce read-only properties.
     *
     * @throws \BadMethodCallException always
     */
    public function &ref(string $path, bool $add = TRUE) {
        throw new BadMethodCallException('ref() not allowed');
    }

    /**
     * Retrieve contents of the container based on a FatFree-like path
     * expression, as a reference.
     *
     * If $add is set to true, adds non-existent keys,
     * array elements, and object properties.
     * 
     * If the path cannot be traversed (for example `a.b.c` but `a.b` is not
     * an array), this function returns null.
     *
     * @param string $path the path
     * @param ?int $limit the number of path elements to traverse, or null for
     * unlimited
     * @return mixed the contents of the container matching the path
     * @throws \InvalidArgumentException if $path is empty
     */
    protected function &readOnlyRef(string $path, ?int $limit = NULL) {
        $null = NULL;

        $parts = $this->splitPath($path);
        if ($limit != null) $parts = array_slice($parts, 0, -$limit);

        if (!$parts || !preg_match('/^\w+$/', $parts[0])) throw new InvalidArgumentException('$path is empty or invalid');

        $var = $this->readonly;

        foreach ($parts as $part) {
            if ($part == self::OBJECT_SEP) continue;

            if (!is_array($var)) $var=[];
            if (array_key_exists($part,$var)) {
                $var = &$var[$part];
            } else {
                $var = &$null;
                break;
            }
        }
        return $var;
    }

    /**
     * Recursively applies a specified callback to a multi-dimensional array,
     * ignoring lists.
     * 
     * @param callable $callback the callback to apply
     * @param array<mixed> $array the array to map
     * @return array<mixed> the mapped array
     */
    protected function arrayMapRecursive(callable $callback, array $array): array {
        return array_map(
            fn($item) => (is_array($item) && !array_is_list($item)) ? $this->arrayMapRecursive($callback, $item) : $callback($item),
            $array
        );
    }
}
?>
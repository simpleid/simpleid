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

namespace SimpleID\Store;

use \Prefab;
use SimpleID\Crypt\SecureString;

/**
 * Serialises items to and from JSON so that they can be stored.
 * 
 * The following values may be stored:
 *
 * - plain PHP data types that can be converted to JSON with `json_encode()`
 * - {@link Storable} objects, provided that the class is registered for
 *   the item type
 * - {@link SecureString} objects, which are stored in a tagged form
 *
 * @phpstan-type _MigrationCallable callable((scalar|array<mixed>), int): (scalar|array<mixed>)
 * @phpstan-type _TypeInfo array{version: int, expected_classes: array<class-string<Storable>>, expirable?: bool, migrate?: _MigrationCallable}
 * @phpstan-type _Document array{version: int, id: string, type: string, data: (scalar|array<mixed>), class?: class-string<Storable>, expires?: int}
 */
class Serializer extends Prefab {
    public const TAG_PREFIX = '!';

    public const PLAIN_VERSION = 1;

    /** @var array<string, _TypeInfo> the registered item types */
    private $types = [];

    /**
     * Registers a set of item types. If a type is already registered, it
     * is replaced.
     * 
     * @param array<string, _TypeInfo> $types the item types to register
     * @return void
     */
    public function registerStorableTypes(array $types): void {
        $this->types = array_merge($this->types, $types);
    }

    /**
     * Returns the type information registered for an item type.  If no item type is
     * registered, a default is returned which stores plain values at
     * version {@link StoreType::VERSION}.
     *
     * @param string $type the item type
     * @return _TypeInfo the item type
     */
    public function getType(string $type): array {
        if (!isset($this->types[$type])) $this->types[$type] = ['version' => self::PLAIN_VERSION, 'expected_classes' => []];
        return $this->types[$type];
    }

    /**
     * Returns every class which may be stored under any registered item type.
     *
     * @return array<class-string<Storable>> the classes
     */
    public function getStorableClasses(): array {
        $classes = [];
        foreach ($this->types as $type) {
            $classes = array_merge($classes, $type['expected_classes']);
        }
        return array_values(array_unique($classes));
    }

    /**
     * Serialises a value as a store document.
     *
     * @param string $type the item type
     * @param string $id the item ID
     * @param mixed $value the value to store: a {@link Storable} object of a
     * class registered for the item type, a {@link SecureString}, or a scalar
     * or array
     * @return string the store document, as JSON
     * @throws StoreException if the value cannot be stored
     */
    public function encode(string $type, string $id, mixed $value, ?int $ttl = null): string {
        $version = (array_key_exists($type, $this->types)) ? $this->types[$type]['version'] : self::PLAIN_VERSION;
        $document = [ 'version' => $version, 'id' => $id, 'type' => $type ];
        if ($ttl != null) $document['expires'] = time() + $ttl;

        if (is_object($value)) {
            if ($value instanceof SecureString) {
                $document['data'] = [self::TAG_PREFIX . SecureString::TAG => $value->__toString() ];
            } else {
                if (!$value instanceof Storable) {
                    throw new StoreException('An object of class ' . get_class($value) . ' cannot be stored: objects must implement ' . Storable::class);
                }
                $class = get_class($value);
                $this->checkStorableClass($type, $class);
                $document['class'] = $class;
                $document['data'] = $this->validate($value->getStoreData(), 'data');
            }
        } else {
            $document['data'] = $this->validate($value, 'data');
        }

        return json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * Parses a store document.
     *
     * The document is decoded and checked: it must be a store document for
     * the specified item type, and it must not have been written under a
     * later version of the data layout than the running code understands.
     *
     * @param string $type the item type
     * @param string $json the store document, as JSON
     * @return _Document the decoded store document
     * @throws ItemExpiredException if the document has expired
     * @throws \JsonException if the document is not valid JSON
     * @throws StoreException if the document is not a valid store document
     * for the item type or an invalid version
     */
    public function parse(string $type, string $json): array {
        /** @var _Document $document */
        $document = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($document)) throw new StoreException('Store document is not a JSON object');

        /** @var _Document $document */
        $version = $document['version'] ?? null;
        if (!is_int($version) || $version < 1) throw new StoreException('Store document does not have a valid version');

        if (array_key_exists('expires', $document) && ($document['expires'] < time()))
            throw new ItemExpiredException('Item has expired', expires: $document['expires']);

        $document_type = $document['type'] ?? null;
        if (!is_string($document_type)) throw new StoreException('Store document does not have an item type');
        if ($document_type !== $type) {
            throw new StoreException('Store document has item type ' . $document_type . ', but item type ' . $type . ' was expected');
        }

        if (array_key_exists('class', $document)) {
            $class = $document['class'];
            if (!is_string($class)) throw new StoreException('Store document does not have a valid class');
            $this->checkStorableClass($type, $class);
            if (!is_array($document['data'] ?? null)) throw new StoreException('Store document for a storable object does not have data');
        }
        if (!array_key_exists('data', $document)) throw new StoreException('Store document does not have data');

        $current_version = (array_key_exists($type, $this->types)) ? $this->types[$type]['version'] : self::PLAIN_VERSION;
        if ($version > $current_version) {
            throw new StoreException('Data for item type ' . $type . ' were written using data version ' . $version
                . ', but this version of SimpleID can only read data up to version ' . $current_version);
        }

        return $document;
    }

    /**
     * Returns whether a store document was written under an earlier version
     * of the data layout, and therefore needs to be migrated.
     *
     * @param string $type the item type
     * @param array<string, mixed> $document the store document, as returned by {@link parse()}
     * @return bool true if the document needs to be migrated
     */
    public function needsMigration(string $type, array $document): bool {
        $doc_version = $document['version'] ?? null;
        $current_version = (array_key_exists($type, $this->types)) ? $this->types[$type]['version'] : self::PLAIN_VERSION;

        return is_int($doc_version) && $doc_version < $current_version;
    }

    /**
     * Migrates a store document to the current version of the data layout.
     *
     * The document should be stored again after it has been migrated.
     *
     * @param string $type the item type
     * @param _Document $document the store document, as returned by {@link parse()}
     * @return _Document the migrated store document
     * @throws StoreException if the data cannot be migrated
     */
    public function migrate(string $type, array $document): array {
        $store_type = $this->types[$type];
        if (!$this->needsMigration($type, $document)) return $document;

        $old_version = $document['version'];

        if (!array_key_exists('migrate', $this->types[$type])) {
            throw new StoreException("Cannot migrate $type from $old_version");
        }
        $migrate = $this->types[$type]['migrate'];
        $document['data'] = $migrate($document['data'], $old_version);
        $document['version'] = $this->types[$type]['version'];
        return $document;
    }

    /**
     * Returns the value represented by a store document.
     *
     * If the document stores a storable object, the object is rebuilt using
     * {@link Storable::fromStoreData()}.
     *
     * @param string $type the item type
     * @param _Document $document the store document
     * @return mixed the value
     * @throws StoreException if the document does not represent a valid value
     */
    public function hydrate(string $type, array $document): mixed {
        if (array_key_exists('class', $document)) {
            $class = $document['class'];
            if (!is_string($class)) throw new StoreException('Store document does not have a valid class');
            $this->checkStorableClass($type, $class);

            $data = $document['data'] ?? null;
            if (!is_array($data)) throw new StoreException('Store document for a storable object does not have data');

            /** @var class-string<Storable> $class */
            try {
                $item = $class::fromStoreData($data);
                $item->setStoreID($document['id']);
            } catch (\TypeError $e) {
                throw new StoreException('Cannot rebuild an object of class ' . $class . ' from stored data: ' . $e->getMessage(), 0, $e);
            }
            if (!$item instanceof Storable) throw new StoreException('Cannot rebuild an object of class ' . $class . ' from stored data');
            return $item;
        } elseif (is_array($document['data']) && array_key_exists(self::TAG_PREFIX . SecureString::TAG, $document['data'])) {
            return new SecureString($document['data'][self::TAG_PREFIX . SecureString::TAG]);
        }

        return $document['data'];
    }

    /**
     * Encodes a store document as JSON.
     *
     * @param array<string, mixed> $document the store document
     * @return string the store document, as JSON
     */
    public function toJSON(array $document): string {
        return json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * Checks a value which is to be stored, and converts the objects which
     * can be stored to their stored form.
     *
     * @param mixed $value the value
     * @param string $path the path of the value within the data, used in
     * error messages
     * @return mixed the validated value
     * @throws StoreException if the value (or a value it contains) cannot
     * be stored
     */
    protected function validate(mixed $value, string $path): mixed {
        if (is_array($value)) {
            foreach ($value as $key => $item) {
                $value[$key] = $this->validate($item, $path . (is_int($key) ? '[' . $key . ']' : '.' . $key));
            }
            return $value;
        }

        if (is_object($value)) {
            if ($value instanceof SecureString) return [self::TAG_PREFIX . SecureString::TAG => $value->__toString() ];
            if ($value instanceof \stdClass) return $this->validate((array)$value, $path);
            throw new StoreException('An object of class ' . get_class($value) . ' at ' . $path . ' cannot be stored: objects must implement ' . Storable::class);
        }

        if (is_float($value) && !is_finite($value)) {
            throw new StoreException('A non-finite number at ' . $path . ' cannot be stored');
        }
        if (is_string($value) && preg_match('//u', $value) !== 1) {
            throw new StoreException('A string at ' . $path . ' is not valid UTF-8 and cannot be stored');
        }
        if ($value !== null && !is_scalar($value)) {
            throw new StoreException('A value of an unsupported type at ' . $path . ' cannot be stored');
        }

        return $value;
    }

    /**
     * Checks that a class may be stored under an item type.
     *
     * The class must be a subclass of a class registered for the item type.
     * This check is made before the class is examined in any other way, so that a class named
     * in stored data is never autoloaded unless the running code has
     * registered it.
     *
     * @param string $type the item type
     * @param class-string $class the class name
     * @return void
     * @throws StoreException if the class cannot be stored under the item type
     */
    protected function checkStorableClass(string $type, string $class): void {
        $allowed = false;

        if (!array_key_exists($type, $this->types)) {
            throw new StoreException('Item type ' . $type . ' not registered');
        }

        $expected_classes = $this->types[$type]['expected_classes'];
        foreach ($expected_classes as $expected_class) {
            if (is_a($class, $expected_class, true)) {
                $allowed = true;
                break;
            }
        }

        if (!$allowed) {
            throw new StoreException('Objects of class ' . $class . ' cannot be stored under item type ' . $type);
        }
        if (!is_a($class, Storable::class, true)) {
            throw new StoreException('Class ' . $class . ' does not implement ' . Storable::class . ' and cannot be stored');
        }
    }
}

?>

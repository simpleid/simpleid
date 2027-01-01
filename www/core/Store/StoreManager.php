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

use \Base;
use \Prefab;
use SimpleID\Auth\AuthManager;
use SimpleID\Base\CronEvent;
use SimpleID\Crypt\Random;
use SimpleID\Crypt\SecureString;
use SimpleID\Crypt\SecurityToken;
use SimpleID\Models\Client;
use SimpleID\Models\User;
use SimpleID\Protocols\Connect\ConnectDynamicClient;
use SimpleID\Protocols\OAuth\OAuthDynamicClient;
use SimpleID\Protocols\OpenID\RelyingParty;

/**
 * Singleton class that manages data storage.
 *
 * Each item that can be stored in SimpleID is identified using an
 * *item type* and an *identifier* unique to that type.  An item
 * is typically (but is not required to be) represented by a class
 * implementing the {@link Storable} interface.
 *
 * A mechanism used to store or retrieve an item (such as a file
 * system, a LDAP directory or a database) is called a *store*.
 * A store is identified with a name, where the name represents the
 * item type or the group of item types it is able to store or retrieve.
 * 
 * The following item types are explicitly handled:
 * 
 * - user
 * - client
 * 
 * A special item type `keyvalue` is also defined for items which are not
 * explicitly handled by another store.
 * 
 * There can be multiple stores defined for each item type. These stores
 * are organised based on their *capabilities* and their *weights*.
 * 
 * A store's capabilities can include one or more of the following:
 * 
 * - CAPABILITY_DIRECTORY - a definitive source of whether an item exists
 * - CAPABILITY_READ - ability to retrieve data for an item
 * - CAPABILITY_WRITE_OWN - ability to update data that are explicitly provided
 *   by the store
 * - CAPABILITY_WRITE_ANY - ability to write arbitary data for the item
 * - CAPABILITY_CREATE - ability to create new items
 * 
 * Stores with a lower assigned weight are queried first. For read operations,
 * once a store with the lowest weight is successfully queries, stores with
 * a higher weight are not queried.
 * 
 * Stores are typically (but not always) implemented by modules. Modules
 * register their stores by responding to the {@link StoreCollectionEvent} event.
 * The minimum required stores are implemented by {@link DefaultStoreModule}.
 *
 * Data can be loaded and saved using the methods `loadXX()`, `saveXX()`
 * `deleteXX()`, where XX is the item type in camel case.  These
 * are implemented using the magic method {@link __call()}, which
 * calls {@link load()}, {@link save()} and {@link delete()}.  Plain
 * values (scalars and arrays) are loaded and saved using {@link get()}
 * and {@link set()}.
 * 
 * ## Special cases
 *
 * - **Users.**  User data are split across two stores: user:read/write
 *   and user_cfg:read/write (which defaults to keyvalue:read/write).  user_cfg
 *   is the store used by SimpleID to write its own data on users (e.g. user
 *   preferences and past activity).  Splitting user data across two stores
 *   enable the use of a read-only directory service (e.g. LDAP) for directory
 *   information (user:read) while using another storage mechanism for
 *   preferences (user_cfg:read/write).
 *
 * - **Settings.** Convenience methods {@link getSetting()}, {@link setSetting()}
 *   and {@link deleteSetting()} are provided.
 *
 * @method Storable loadAuth(string $id)
 * @method void saveAuth(Storable $item)
 * @method void deleteAuth(Storable $item)
 * @method void saveClient(Storable $item)
 * 
 * @phpstan-type _StoreInfo array{module: StoreInterface, weight: int, capabilities: int}
 * @phpstan-import-type _TypeInfo from Serializer
 */
class StoreManager extends Prefab {
    /** @var array<string, array<_StoreInfo>> a mapping between the identifier of a store and its store module */
    protected $stores = [];

    /** @var array<string> a list of item types which can expire */
    protected $expirable_types = [];

    /** @var bool whether {@link initStores()} has been called successfully */
    private $has_inited = false;

    /** @var array<string, mixed> items and values loaded in this request */
    private $cache = [];

    public const CAPABILITY_DIRECTORY = 0b1;
    public const CAPABILITY_READ = 0b10;
    public const CAPABILITY_WRITE_OWN = 0b100;
    public const CAPABILITY_WRITE_ANY = 0b1000;
    public const CAPABILITY_CREATE = 0b10000;

    public const CAPABILITY_WRITE = self::CAPABILITY_WRITE_OWN | self::CAPABILITY_WRITE_ANY;
    public const CAPABILITY_ALL = self::CAPABILITY_DIRECTORY | self::CAPABILITY_READ | self::CAPABILITY_WRITE | self::CAPABILITY_CREATE;

    /**
     * Checks whether a store module exists to handle each store.
     *
     * This function triggers a PHP error if there is a store that
     * is not handled by at least one store module.
     * 
     * @return void
     */
    public function initStores() {
        $serializer = Serializer::instance();

        /* Register builtin types
         *
         * We do the registrations here because these types are not implemented
         * in modules. When garbage collection occurs, only types registered here
         * and those returned by the StoreCollectionEvent are registered.
         */
        $this->addExpirableType(SecurityToken::STORE_ITEM_TYPE);
        $this->addExpirableType(AuthManager::SESSION_SERVER_DATA_ITEM_TYPE);

        $serializer->registerStorableTypes([
            'user_cfg' => ['version' => 1, 'expected_classes' => [User::class]],
            'client' => ['version' => 1, 'expected_classes' => [Client::class, RelyingParty::class, OAuthDynamicClient::class, ConnectDynamicClient::class]],
        ]);

        $event = new StoreCollectionEvent();
        \Events::instance()->dispatch($event);

        $this->stores = $event->getStores();

        $types = $event->getTypes();
        $this->addExpirableType($types);
        $serializer->registerStorableTypes($types);

        \Listeners::instance()->on(CronEvent::class, [ $this, 'onCronEvent' ]);

        $this->has_inited = true;

        if (!$this->hasStore('user', self::CAPABILITY_DIRECTORY))
            throw new StoreException('No user directory store');
        if (!$this->hasStore('client', self::CAPABILITY_DIRECTORY))
            throw new StoreException('No client directory store');

        // hasStore() searches for stores with any capability. Therefore
        // if we want both read and write we need to call these separately
        if (!$this->hasStore('keyvalue', self::CAPABILITY_READ))
            throw new StoreException('No keyvalue store');
        if (!$this->hasStore('keyvalue', self::CAPABILITY_WRITE_ANY))
            throw new StoreException('No keyvalue store');
        if (!$this->hasStore('keyvalue', self::CAPABILITY_CREATE))
            throw new StoreException('No keyvalue store');
    }

    /**
     * Finds a generic item based on specified criteria.  The criteria should identify
     * a single item uniquely.
     *
     * The criteria name is specified as a FatFree path.
     *
     * @param string $type the item type
     * @param string $criteria the criteria name
     * @param string $value the criteria value
     * @return Storable|null the item or null if no item is found
     */
    public function find($type, $criteria, $value) {
        $id = null;

        $stores = $this->getStores($type, self::CAPABILITY_DIRECTORY);
        foreach ($stores as $store) {
            $id = $store->find($type, $criteria, $value);
            if ($id != null) continue;
        }
        
        if ($id != null) return $this->load($type, $id);
        return null;
    }

    /**
     * Returns an array of item IDs for a particular item type.
     * 
     * Note that item IDs may be returned naively. That is, there is no verification that
     * any of the item IDs may contain valid data (e.g. the item may have expired).
     * 
     * @param string $type the item type
     * @return array<string> a list of item IDs
     */
    public function list(string $type): array {
        $result = [];
        $stores = $this->getStores($type, self::CAPABILITY_READ);
        foreach ($stores as $store) {
            $result = array_merge($result, $store->list($type));
        }

        return array_unique($result);
    }

    /**
     * Returns whether an item with a specified item ID exists.
     *
     * @param string $type the item type
     * @param string $id the identifier of the item to load
     * @return bool true if the item exists
     */
    public function exists(string $type, string $id): bool {
        $result = false;
        $stores = $this->getStores($type, self::CAPABILITY_READ);
        foreach ($stores as $store) {
            $result = $store->exists($type, $id);
            if ($result == true) continue;
        }

        return $result;
    }

    /**
     * Loads an item for a specified item ID.
     *
     * The item ID must exist.  You should check whether the item ID exists with
     * the {@link exists()} function
     *
     * @param string $type the item type
     * @param string $id the identifier of the item to load
     * @return mixed the item, or null if no item is stored
     * @throws StoreException if the data stored for the item is not a storable object
     */
    public function load(string $type, string $id): mixed {
        $cache_name = $type . ':' . $id;
        if (isset($this->cache[$cache_name])) return $this->cache[$cache_name];

        $value = null;
        $stores = $this->getStores($type, self::CAPABILITY_READ);
        foreach ($stores as $store) {
            $value = $store->read($type, $id);
            if ($value != null) continue;
        }

        if ($value === null) return null;

        if ($value instanceof Storable) $value->setStoreID($id);
        $this->cache[$cache_name] = $value;

        return $value;
    }

    /**
     * Writes a value to every store which can write the item type.
     * 
     * This data is stored in the store file.
     *
     * @param string $type the item type
     * @param Storable|string $id the item to save, the identifier of the item
     * @param mixed $value the value to write if $id is not a Storable
     * @param ?int $ttl null if the item is to be stored permanently, 
     * or the time to live in seconds
     * @return void
     */
    public function save(string $type, Storable|string $id, mixed $value = null, ?int $ttl = null): void {
        if ($ttl != null) {
            if (!in_array($type, $this->expirable_types))
                throw new StoreException("$type has not been registered as expirable");
        }

        if ($id instanceof Storable) {
            $value = $id;
            $id = $value->getStoreID();
        }

        $this->cache[$type . ':' . $id] = $value;

        /** @var array<WriteableStoreInterface> $stores */
        $stores = $this->getStores($type, self::CAPABILITY_WRITE_ANY);

        foreach ($stores as $store) {
            $store->write($type, $id, $value, $ttl);
        }
    }

    /**
     * Deletes item data.
     *
     * @param string $type the item type
     * @param Storable|string $id the item to delete, or the identifier of the item to delete
     * @return void
     */
    public function delete(string $type, Storable|string $id): void {
        if ($id instanceof Storable) $id = $id->getStoreID();

        unset($this->cache[$type . ':' . $id]);

        /** @var array<WriteableStoreInterface> $stores */
        $stores = $this->getStores($type, self::CAPABILITY_WRITE_ANY);

        foreach ($stores as $store) {
            $store->delete($type, $id);
        }
    }

    /**
     * Loads a user.
     *
     * @param string $uid the user ID
     * @return \SimpleID\Models\User|null the user or null
     */
    public function loadUser($uid) {
        /** @var ?\SimpleID\Models\User $user */
        $user = $this->load('user', $uid);
        
        return $user;
    }

    /**
     * Saves a user.
     * 
     * @param \SimpleID\Models\User $user the user to save
     * @return void
     */
    public function saveUser($user) {
        if ($this->hasStore('user', self::CAPABILITY_WRITE_ANY)) {
            $this->save('user', $user);
        } else {
            $this->save('user_cfg', $user);
        }
    }

    /**
     * Finds a user, including searching through the writeable
     * attributes (such as saved preferences).
     *
     * @param string $criteria the criteria name
     * @param string $value the criteria value
     * @return Storable|null the user or null if no user is found
     */
    public function findUser($criteria, $value) {
        // This function only searches through the identity files and not
        // through the user_cfg files (if they exist)
        $result = $this->find('user', $criteria, $value);

        if ($result != null) {
            $uid = $result->getStoreID();
            $result = $this->loadUser($uid);
        } elseif (!$this->hasStore('user:write', self::CAPABILITY_WRITE_ANY, false)) {
            $id = null;

            // There may be dynamically created users
            $stores = $this->getStores('user_cfg', self::CAPABILITY_READ);
            foreach ($stores as $store) {
                $id = $store->find('user_cfg', $criteria, $value);
                if ($id != null) continue;
            }
            if ($id != null) $result = $this->loadUser($id);
        }

        return $result;
    }

    /**
     * Loads a client, recasted to a specified class if required.
     *
     * `$class_name` must be a subclass of {@link SimpleID\Models\Client}.  If `$class_name` is
     * null, then the original class saved with the client is returned.
     *
     * @param string $cid the client ID
     * @param string $class_name the name of the class in which the data is
     * to be cast, nor null
     * @return \SimpleID\Models\Client|null the client or null
     */
    public function loadClient($cid, $class_name = null) {
        /** @var \SimpleID\Models\Client $client */
        $client = $this->load('client', $cid);
        if ($client == null) return null;

        if (($class_name == null) || !is_subclass_of($class_name, get_class($client), true)) {
            return $client;
        } else {
            $new_client = new $class_name($client->toArray());
            $new_client->loadFieldsFrom($client);
            return $new_client;
        }
    }

    /**
     * Loads an application setting.
     *
     * @param string $name the name of the setting to return
     * @param mixed $default the default value to use if this variable has never been set
     * @return scalar|array<mixed>|SecureString the value of the setting
     */
    public function getSetting($name, $default = NULL) {
        $value = $this->load('setting', $name);
        if ($value == null) $value = $default;
        return $value;
    }

    /**
     * Saves an application setting.
     *
     * @param string $name the name of the setting to save
     * @param scalar|array<mixed>|SecureString $value the value of the setting
     * @return void
     */
    public function setSetting($name, $value) {
        $this->save('setting', $name, $value);
    }

    /**
     * Deletes an application setting.
     *
     * @param string $name the name of the setting to delete
     * @return void
     */
    public function deleteSetting($name) {
        $this->delete('setting', $name);
    }

    /**
     * Loads or generates a random string to be used as an encryption
     * and/or key.
     * 
     * This function is a wrapper for {@link getSetting()} to load
     * a key.  If the value is a {@link SecureString}, then it is
     * decoded automatically.  If the value is not a SecureString, then
     * this function will migrate the value to a SecureString.
     * 
     * If the key does not exist, it is automatically generated using
     * the specified number of bytes.
     *
     * @param string $name the name of the setting to return
     * @param bool $binary true if the key is to be returned as a binary string
     * @param int<1, max> $num_bytes if the key does not exist, the number of random bytes
     * required
     * @return string the key as a binary or base64url encoded string
     */
    public function getKey($name, $binary = false, $num_bytes = 32) {
        $setting = $this->getSetting($name);

        if ($setting == null) {
            $rand = new Random();
            $encoded_plaintext = trim(strtr(base64_encode($rand->bytes($num_bytes)), '+/', '-_'), '=');

            $this->setSetting($name, SecureString::fromPlaintext($encoded_plaintext));
        } elseif (is_string($setting)) {
            // A base64 or base64url encoded string - convert to SecureString
            $encoded_plaintext = trim(strtr($setting, '+/', '-_'), '=');
            $this->setSetting($name, SecureString::fromPlaintext($encoded_plaintext));
        } elseif ($setting instanceof SecureString) {
            $encoded_plaintext = SecureString::getPlaintext($setting);
        } else {
            throw new \UnexpectedValueException('Unexpected type for setting');
        }

        return ($binary) ? base64_decode(strtr($encoded_plaintext, '-_', '+/')) : $encoded_plaintext;
    }

    /**
     * Magic method which calls {@link load()}, {@link save()} and {@link delete()}.
     *
     * @param string $method
     * @param array<mixed> $args
     * @return mixed
     */
    public function __call($method, $args) {
        $f3 = Base::instance();
        list($verb, $type) = explode('_', $f3->snakecase($method), 2);
        if (method_exists($this, $verb)) {
            array_unshift($args, $type);
            return call_user_func_array([ $this, $verb ], $args);
        }
    }

    /**
     * Returns a list of item types that have been registered as expirable
     * 
     * @return array<string> a list of expirable types
     */
    public function getExpirableTypes() {
        return $this->expirable_types;
    }

    /**
     * Registers an item type as expirable, i.e. can have an expiry time set
     *
     * @param string|array<string, _TypeInfo> $type the type, or a array of
     * types, to add
     * @return void
     */
    public function addExpirableType(string|array $type) {
        if (is_array($type)) {
            foreach ($type as $type_name => $info) {
                if (array_key_exists('expirable', $info) && $info['expirable'] && !in_array($type_name, $this->expirable_types)) {
                    $this->expirable_types[] = $type_name;
                }
            }
        } elseif (!in_array($type, $this->expirable_types)) {
            $this->expirable_types[] = $type;
        }
    }

    /**
     * Returns whether a store with any of the specified capabilities for a specified item type exists.
     * 
     * @param string $type the item type
     * @param int $capabilities the required capabilities
     * @param bool $use_keyvalue_type if the item type is not explicitly handled, return
     * true if a store is set up for the `keyvalue` item type
     * @return bool true if a store exists
     * @throws StoreException if the store API has not been initialised
     */
    public function hasStore(string $type, int $capabilities, bool $use_keyvalue_type = true): bool {
        return count($this->getStores($type, $capabilities, $use_keyvalue_type)) > 0;
    }

    /**
     * Returns the stores with any of the specified capabilities for the specified item type.
     * 
     * @param string $type the item type
     * @param int $capabilities the required capabilities
     * @param bool $use_keyvalue_type if the item type is not explicitly handled, return
     * the stores for the `keyvalue` item type
     * @return array<StoreInterface> a list of stores
     * @throws StoreException if the store API has not been initialised
     */
    protected function getStores(string $type, int $capabilities, bool $use_keyvalue_type = true): array {
        if (!$this->has_inited)
            throw new StoreException('Store API has not been initialised');

        if (isset($this->stores[$type])) {
            $list = $this->stores[$type];
        } elseif ($use_keyvalue_type && isset($this->stores['keyvalue'])) {
            $list = $this->stores['keyvalue'];
        } else {
            return [];
        }

        return array_map(fn($info) => $info['module'],
            array_filter($list, fn($info): bool => ($info['capabilities'] & $capabilities) !== 0)
        );
    }

    /**
     * @return void
     */
    public function onCronEvent(CronEvent $event) {
        foreach ($this->stores as $type => $stores) {
            foreach ($stores as $info) {
                if (($info['capabilities'] & self::CAPABILITY_WRITE) !== 0) {
                    /** @var WriteableStoreInterface $store */
                    $store = $info['module'];
                    $event->addResult('Running garbage collection on ' . $store::class);
                    $store->gc();
                }
            }
        }
    }
}

?>

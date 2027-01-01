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

/**
 * An interface for stores that supports finding and reading store items.
 * 
 * Items that can be stored include PHP scalars and arrays,
 * {@link \SimpleID\Crypt\SecureString SecureString}, and objects that
 * implement the {@link Storable} interface where its item type has been
 * registered. Items must be able to be encoded in JSON, either natively
 * or via the {@link Storable::getStoreData()} method.
 * 
 * If a store also supports writing items, it should implement the
 * {@link WritableStore} interface.
 */
interface StoreInterface {
    /**
     * Processes the event to collect information on the stores provided
     * by this module.
     * 
     * @param StoreCollectionEvent $event the event
     * @return void
     * @see StoreManager::initStores()
     */
    function onStoreCollectionEvent(StoreCollectionEvent $event): void;

    /**
     * Finds an item with the specified type and search criteria.
     * The search criteria is defined by the store.
     *
     * @param string $type the item type
     * @param string $criteria the criteria name
     * @param mixed $value the criteria value
     * @return string|null the item identifier or null if no item matches the
     * specified criteria
     */
    public function find($type, $criteria, $value);

    /**
     * Returns an array of item IDs for a particular item type.
     * 
     * Note that item IDs may be returned naively. That is, there is no verification that
     * any of the item IDs may contain valid data (e.g. the item may have expired).
     * 
     * @param string $type the item type
     * @return array<string> a list of item IDs
     */
    public function list($type);

    /**
     * Reads an item.
     *
     * @param string $type the item type
     * @param string $id the item identifier
     * @return Storable|\SimpleID\Crypt\SecureString|array<mixed>|scalar|null the item or null if no item is stored
     * under the identifier
     */
    public function read($type, $id);

    /**
     * Returns whether an item exists.
     *
     * @param string $type the item type
     * @param string $id the item identifier
     * @return bool true if the item exists
     */
    public function exists($type, $id);
}

?>
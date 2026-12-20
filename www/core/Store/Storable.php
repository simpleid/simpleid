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
 */

namespace SimpleID\Store;

/**
 * Interface representing an item that can be stored using
 * {@link StoreManager}.
 * 
 * An item that can be stored using StoreManager must provide the following:
 * 
 * 1. The *item type* returned by {@link getStoreType()}. The item type
 *    must be registered with StoreManager.
 * 2. The *item ID*, which must be unique among items with the same type.
 * 3. The *item data*, the data which is to be stored.
 *
 * When the item is loaded, the object is rebuilt by {@link fromStoreData()}.
 */
interface Storable {
    /**
     * Returns the item type for this object
     *
     * @return string the item type
     */
    public function getStoreType();

    /**
     * Returns the unique item ID for this object.
     * 
     * @return string the ID for this object
     */
    public function getStoreID();

    /**
     * Sets the unique item ID for this object
     *
     * The ID should be:
     *
     * - unique for all items of this type; and
     * - able to be used as a file name.
     *
     * @param string $id the ID for this object
     * @return void
     */
    public function setStoreID($id);

    /**
     * Returns a representation of the data for this item to be stored.
     * 
     * The representation must be an array which can be JSON encoded.
     *
     * @return array<string, mixed> the data to be stored
     */
    public function getStoreData(): array;

    /**
     * Creates an item from data previously provided by
     * {@link getStoreData()}.
     *
     * This method is the only way a storable object is created from data
     * read from the store.  It must not rely on any state other than $data,
     * and it should not call the constructor of the class: subclasses may
     * have constructors which require arguments that are not part of the
     * stored data.
     *
     * @param array<string, mixed> $data the persisted data
     * @return static the item
     */
    public static function fromStoreData(array $data): static;
}

?>
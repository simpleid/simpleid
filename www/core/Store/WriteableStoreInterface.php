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
 * An interface for stores that supports writing and deleting store items.
 */
interface WriteableStoreInterface extends StoreInterface {
    /**
     * Writes an item.
     *
     * @param string $type the item type
     * @param string $id the item identifier
     * @param Storable|\SimpleID\Crypt\SecureString|array<mixed>|scalar $value the item or value
     * @param ?int $ttl null if the item is to be stored permanently, 
     * or the time to live in seconds
     * @return void
     */
    public function write($type, $id, $value, $ttl = null);

    /**
     * Deletes an item.
     *
     * @param string $type the item type
     * @param string $id the item identifier
     * @return void
     */
    public function delete($type, $id);

    /**
     * Removes any stale items.
     * 
     * Note that this method is not called automatically. Modules implementing
     * this store should also implement a way to call this method, e.g. by
     * adding a listener to {@link SimpleID\Base\CronEvent}
     * 
     * @return void
     */
    public function gc();
}

?>
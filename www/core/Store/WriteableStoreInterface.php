<?php
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2026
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
     * @return void
     */
    public function write($type, $id, $value);

    /**
     * Deletes an item.
     *
     * @param string $type the item type
     * @param string $id the item identifier
     * @return void
     */
    public function delete($type, $id);
}

?>
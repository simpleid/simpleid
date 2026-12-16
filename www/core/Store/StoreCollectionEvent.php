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

namespace SimpleID\Store;

use SimpleID\Util\Events\BaseEvent;

/**
 * An event to collect data on stores supported by modules.
 * 
 * This event is called by {@link StoreManager::initStores()}
 * 
 * @phpstan-type _StoreInfo array{module: StoreInterface, weight: int, capabilities: int}
 */
class StoreCollectionEvent extends BaseEvent {
    public const DEFAULT_WEIGHT = 0;
    public const FALLBACK_WEIGHT = 100;

    /** @var array<mixed> */
    protected $stores = [];

    /**
     * Adds a module as a store for a specified item type.
     * 
     * The module must implement {@link StoreInterface}.
     * 
     * The weight is used to order the priority the modules are called, with
     * the lowest weight first.
     * 
     * This method may be called more than once, if the module handles multiple
     * item types.
     *
     * @param StoreInterface $module the name of the module
     * @param string $type the item type
     * @param int $weight the weight
     * @param int $capabilities the capabilities of the store
     * @return void
     */
    public function addStore(StoreInterface $module, string $type, int $weight, int $capabilities) {
        if (!isset($this->stores[$type])) $this->stores[$type] = [];

        $this->stores[$type][] = [
            'module' => $module,
            'weight' => $weight,
            'capabilities' => $capabilities
        ];
    }

    /**
     * Returns an ordered list of stores.
     * 
     * @return array<string, array<_StoreInfo>> a list of stores
     */
    public function getStores(): array {
        foreach ($this->stores as $type => $_) {
            // $_ is a copy, and therefore applying uasort() directly will not affect $this->stores
            uasort($this->stores[$type], fn($a, $b): int => $a['weight'] <=> $b['weight'] );
        }
        return $this->stores;
    }
}

?>

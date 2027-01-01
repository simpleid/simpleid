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

use SimpleID\Util\Events\BaseEvent;

/**
 * An event to collect data for the store API, including defining
 * item types and their stores.
 * 
 * Item types based on objects implementing {@link Storable} must
 * be registerd by handling this event.  Modules can add these item
 * types by using the {@link addType()} method.
 * 
 * A module can add a store for an item type by using the 
 * {@link addStore()} method.
 * 
 * This event is called by {@link StoreManager::initStores()}.
 * 
 * @phpstan-import-type _StoreInfo from StoreManager
 * @phpstan-import-type _MigrationCallable from Serializer
 * @phpstan-import-type _TypeInfo from Serializer
 */
class StoreCollectionEvent extends BaseEvent {
    public const DEFAULT_WEIGHT = 0;
    public const FALLBACK_WEIGHT = 100;

    /** @var array<string, _TypeInfo> */
    protected $types = [];

    /** @var array<string, array<_StoreInfo>> */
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
     * Registers an item type for the purpose of storing data.
     * 
     * If an item type is already registered, it is replaced.
     *
     * @param string $type the item type
     * @param class-string<Storable>|array<class-string<Storable>> $classes the {@link Storable} classes
     * (or their subclasses) which may be stored under this item type.
     * @param int $version current the version of the data layout
     * @param ?_MigrationCallable $migrate a callable that is called when the version of the
     * stored data is lower than the current version
     * @param bool $expirable whether the item type can have an expiry set
     * @return void
     */
    public function addType(string $type, string|array $classes = [], int $version = 1, ?callable $migrate = null, bool $expirable = false): void {
        if ($version < 1) throw new \InvalidArgumentException('The version of a item type must be at least 1');

        if (!is_array($classes)) $classes = [$classes];

        $this->types[$type] = [
            'version' => $version,
            'expected_classes' => $classes,
            'expirable' => $expirable
        ];
        if ($migrate != null) $this->types[$type]['migrate'] = $migrate;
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

    /**
     * Returns the registered item types.
     * 
     * @return array<string, _TypeInfo> the item types, keyed by item type
     */
    public function getTypes(): array {
        return $this->types;
    }
}

?>

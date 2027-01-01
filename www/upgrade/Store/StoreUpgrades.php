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

namespace SimpleID\Upgrade\Store;

use SimpleID\Models\Client;
use SimpleID\Models\User;
use SimpleID\Protocols\Connect\ConnectDynamicClient;
use SimpleID\Protocols\OAuth\OAuthDynamicClient;
use SimpleID\Protocols\OpenID\RelyingParty;
use SimpleID\Store\Serializer;
use SimpleID\Store\StoreException;
use SimpleID\Store\StoreManager;


class StoreUpgrades {
    function convertStoreFormatToJSON() {
        $f3 = \Base::instance();
        $config = $f3->get('config');
        $store_dir = $config['store_dir'];
        $results = '';
        
        $serializer = Serializer::instance();
        $store = StoreManager::instance();
        
        $files_to_convert = array_values(array_filter($this->listFiles($store_dir), fn($name) => str_ends_with($name, '.user_cfg') || str_ends_with($name, '.client') || str_ends_with($name, '.auth') || str_ends_with($name, '.setting')));

        foreach ($files_to_convert as $file) {
            $raw = file_get_contents($store_dir . DIRECTORY_SEPARATOR . $file);

            // Skip files that have already been converted
            if ($raw[0] == '{') continue;

            $pos = strrpos($file, '.');
            $id = rawurldecode(substr($file, 0, $pos));
            $type = substr($file, $pos + 1);

            try {
                $value = $f3->unserialize($raw);
                $json = $serializer->encode($type, $id, $value);
                // See if we can read back what has been converted
                $serializer->hydrate($type, $serializer->parse($type, $json));
            } catch (StoreException $e) {
                $results .= 'Cannot update store file ' . $file . ': ' . $e->getMessage() . "\n";
                continue;
            }

            copy($store_dir . DIRECTORY_SEPARATOR . $file, $store_dir . DIRECTORY_SEPARATOR . $file . '.converted');
            file_put_contents($store_dir . DIRECTORY_SEPARATOR .$file, $json, LOCK_EX);
            $results .= 'Converted file: ' . $file;
        }

        return $results;
    }

    /**
     * @return array<string>
     */
    private function listFiles($store_dir): array {
        $files = array_values(array_diff(scandir($store_dir), [ '.', '..' ]));
        sort($files);
        return $files;
    }
}


?>

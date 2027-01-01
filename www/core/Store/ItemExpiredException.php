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
 * An exception that is thrown if an attempt is made to decode an
 * expired item.
 */
class ItemExpiredException extends StoreException {
    protected ?int $expires;

    /**
     * @param string $message the exception message to throw
     * @param int $code the exception code
     * @param ?\Throwable $previous the previous throwable
     * @param ?int $expires the time the item expired
     */
    public function __construct($message = "", $code = 0, $previous = null, $expires = null) {
        parent::__construct($message, $code, $previous);
        $this->expires = $expires;
    }

    /**
     * Returns the time the item expired, if available.
     *
     * @return ?int the time the item expired
     */
    public function getExpires(): ?int {
        return $this->expires;
    }
}

?>
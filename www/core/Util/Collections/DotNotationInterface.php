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

namespace SimpleID\Util\Collections;

use \InvalidArgumentException;
use \ArrayAccess;
use \Countable;
use \IteratorAggregate;
use \Traversable;
use \ArrayIterator;

/**
 * An interface providing methods for accessing arrays using FatFree-like
 * dot-notation.
 *
 */
interface DotNotationInterface {
    /**
     * Retrieve contents of the array based on a FatFree-like path
     * expression
     *
     * @param string $path the path
     * @return mixed the contents of the array matching the path
     * @throws \InvalidArgumentException if $path is empty
     */
    public function get(string $path);

    /**
     * Determines whether a FatFree-like path
     * expression can be resolved
     *
     * @param string $path the path
     * @return bool true if the path can be resolved
     * @throws \InvalidArgumentException if $path is empty
     */
    public function exists(string $path);

    /**
     * Sets the value of the element specified by a FatFree-like path
     * expression.
     * 
     * Note that this will overwrite intermediate parts
     * of the path with array declarations.  For example, the following
     * code:
     * 
     * <code>
     * $wrapper->set('a', 'foo');
     * $wrapper->set('a.b', 'bar');
     * </code>
     * 
     * Will result in `foo` being overwritten.
     *
     * @param string $path the path
     * @param mixed $value the value to set
     * @return void
     * @throws \InvalidArgumentException if $path is empty
     */
    public function set(string $path, $value);

    /**
     * Appends a value to an array element specified by a FatFree-like path
     * expression.
     *
     * @param string $path the path to the array
     * @param mixed $value the value to append
     * @return void
     * @throws \InvalidArgumentException if $path is empty or does not point
     * to an array
     */
    public function append(string $path, $value);

    /**
     * Removes the element specified by a FatFree-like path
     * expression
     *
     * @param string $path the path
     * @return void
     * @throws \InvalidArgumentException if $path is empty
     */
    public function unset(string $path);

    /**
     * Retrieve contents of the array based on a FatFree-like path
     * expression, as a reference.
     *
     * If $add is set to true, adds non-existent keys,
     * array elements, and object properties
     * 
     * If the path cannot be traversed (for example `a.b.c` but `a.b` is not
     * an array), this function returns null.
     *
     * @param string $path the path
     * @param bool $add adds non-existent keys, array elements, and object properties
     * @return mixed the contents of the array matching the path
     * @throws \InvalidArgumentException if $path is empty
     */
    public function &ref(string $path, bool $add = TRUE);
}
?>
<?php
/*
 * SimpleID
 *
 * Copyright (C) Kelvin Mo 2021-2026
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

namespace SimpleID\Base;

use Psr\EventDispatcher\StoppableEventInterface;
use SimpleID\Util\Events\BaseDataCollectionEvent;
use SimpleID\Util\Events\StoppableEventTrait;

/**
 * Event to perform periodic actions.
 * 
 * This event is called by {@link IndexModule::cron()} when the cron endpoint is
 * triggered. Modules that require work to be done periodically (such as clearing
 * up caches) can listen and respond to this event.
 * 
 * Listeners can use {@link addResult()} to add status messages.
 * 
 * If an error is encountered during execution, listeners can call {@link setError()}
 * to indicate that execution is not completed successfully. This will result in an
 * error code to be returned from the cron run.
 */
class CronEvent extends BaseDataCollectionEvent implements StoppableEventInterface {
    use StoppableEventTrait;

    protected bool $error = false;

    /**
     * Sets whether the cron run was completed with errors.
     * 
     * @param bool $error true if an error was encountered
     * @return void
     */
    public function setError(bool $error) {
        $this->error = $error;
    }

    /**
     * Returns whether the cron run was completed with errors.
     * 
     * @return bool true if the cron run was completed with errors
     */
    public function hasError(): bool {
        return $this->error;
    }
}

?>
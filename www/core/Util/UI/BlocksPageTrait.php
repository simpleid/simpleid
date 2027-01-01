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

namespace SimpleID\Util\UI;

use SimpleID\Util\Events\UIBuildEvent;
use SimpleID\Util\UI\Template;

/**
 * A trait containing a function that builds a page based on blocks
 * returned from a UIBuildEvent
 * 
 * @see SimpleID\Util\Events\UIBuildEvent
 */
trait BlocksPageTrait {

    /**
     * Generic function to display a page comprising blocks returned
     * from a UIBuildEvent.
     *
     * @param string $title the page title
     * @param string $event_name the name of the event
     * @param ?array<string, mixed> $params additional parameters to attach
     * to the UIEvent
     * @return void
     */
    protected function blocksPage($title, $event_name, ?array $params = null) {
        // Require HTTPS, redirect if necessary
        $this->checkHttps('redirect', true);

        $event = new UIBuildEvent($event_name, $params);
        \Events::instance()->dispatch($event);

        $tpl = Template::instance();
        $tpl->mergeAttachments($event);
        $this->f3->set('blocks', $event->getBlocks());
        $this->f3->set('title', $title);
        $this->f3->set('layout', 'my_blocks.html');
        print $tpl->render('page.html');
    }
}

?>

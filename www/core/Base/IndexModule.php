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

namespace SimpleID\Base;

use Psr\Log\LogLevel;
use SimpleID\Module;
use SimpleID\ModuleManager;
use SimpleID\Auth\AuthManager;
use SimpleID\Crypt\SecurityToken;
use SimpleID\Util\UI\Template;

/**
 * This module contains generic routes for SimpleID.
 */
class IndexModule extends Module {
    static function init($f3) {
        $f3->route('GET|POST @index: /', 'SimpleID\Base\IndexModule->index');
        $f3->route('GET|POST /continue/@token', 'SimpleID\Base\IndexModule->continueRequest');
        $f3->route('GET /cron [cli]', 'SimpleID\Base\IndexModule->cron');
    }

    /**
     * The default route, called when the q parameter is missing or is invalid.
     *
     * This function performs the following:
     *
     * - This calls the index hook to determine whether other modules would handle this
     *   request
     * - Otherwise, if MyModule is loaded, the dashboard is displayed
     * - If MyModule is not loaded, a blank page is displayed
     *
     * @return void
     */
    public function index() {
        $mgr = ModuleManager::instance();

        $this->logger->log(LogLevel::DEBUG, 'SimpleID\Base\IndexModule->index');
        header('Vary: Accept');

        $event = new RouteContentNegotiationEvent($this->f3->get('ALIAS'), $this->f3->get('REQUEST'), $this->f3->get('SERVER.HTTP_ACCEPT'));
        $dispatcher = \Events::instance();
        $dispatcher->dispatch($event);
        if ($event->isPropagationStopped()) return;

        $auth = AuthManager::instance();
    
        if (!$auth->isLoggedIn()) {
            /** @var \SimpleID\Auth\AuthModule $auth_module */
            $auth_module = $mgr->getModule('SimpleID\Auth\AuthModule');
            $auth_module->loginForm();
        } elseif ($mgr->isModuleLoaded('SimpleID\Base\MyModule')) {
            $this->f3->mock('GET /my/dashboard');
        } else {
            $tpl = Template::instance();
            $this->f3->set('user_header', true);
            $this->f3->set('title', 'SimpleID');
            print $tpl->render('page.html');
        }
    }

    /**
     * Continues a previously saved request.
     *
     * The request is saved as a {@link RequestState}, encoded
     * in a {@link SecurityToken}, which is passed through
     * the <code>token</code> path parameter.
     * 
     * @param \Base $f3
     * @param array<string, mixed> $params
     * @return void
     */
    public function continueRequest($f3, $params) {
        $token = new SecurityToken();
        $payload = $token->getPayload($params['token']);

        if ($payload === null) {
            $this->fatalError($this->f3->get('intl.common.invalid_request'), 400);
            return;
        }

        $request_state = new RequestState($payload);
        $this->f3->mock($request_state->toF3RoutePattern(), $request_state->getParams());
    }

    /**
     * Endpoint to trigger periodic actions. This endpoint can only be called
     * from the command line.
     * 
     * @param \Base $f3
     * @return void
     */
    public function cron($f3) {
        $this->logger->log(LogLevel::DEBUG, 'SimpleID\Base\IndexModule->cron');

        // SEED is different when called from CLI, so give users a chance to set
        // it manually
        if ($f3->exists('GET.seed')) {
            $f3->set('SEED', $f3->get('GET.seed'));
            $this->logger->log(LogLevel::INFO, 'Running cron with seed: ' . $f3->get('SEED'));
        }

        $event = new CronEvent();
        $dispatcher = \Events::instance();
        $dispatcher->dispatch($event);

        $results = $event->getResults();
        foreach ($results as $line) print $line . PHP_EOL;

        if ($event->hasError()) {
            // By default this exits with an error code when run in CLI mode
            $f3->error(500, 'cron run failed');
        }
    }

    /**
     * Listener for cron event. This cleans up the cache directory.
     * 
     * @return void
     */
    public function onCronEvent(CronEvent $event) {
        $f3 = \Base::instance();
        $cache = \Cache::instance();

        /** @var string|false $dsn */
        $dsn = $f3->get('CACHE');
        if ($dsn === false) return;
        list ($type, $cache_dir) = explode('=', $dsn, 2);
        if ($type != 'folder') return;

        $file_regex = '/' . preg_quote($f3->get('SEED') .'.' , '/') . '.*/';
        $glob = glob($cache_dir . '/*');
        if ($glob === false) return;
        foreach ($glob as $file) {
            if (!preg_match($file_regex,basename($file))) continue;

            $raw = file_get_contents($file);
            if ($raw === false) continue;
            list($entry, $time, $ttl) = unserialize($raw);
            if ($time + $ttl < microtime(true)) {
                $event->addResult('Removing stale cache file: ' . $file);
                @unlink($file);
            }
        }
    }
}

?>
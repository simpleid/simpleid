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

namespace SimpleID\Upgrade;

use Symfony\Component\Yaml\Yaml;
use Composer\Semver\Comparator;
use Composer\Semver\Semver;
use SimpleID\Module;
use SimpleID\Auth\AuthManager;
use SimpleID\Crypt\Random;
use SimpleID\Crypt\SecurityToken;
use SimpleID\Store\StoreCollectionEvent;
use SimpleID\Store\StoreManager;
use SimpleID\Util\Events\BaseDataCollectionEvent;
use SimpleID\Util\UI\Template;

/**
 * SimpleID upgrade module.
 *
 * This script performs various upgrades to SimpleID's storage backend, which
 * are required for different versions of SimpleID.
 * 
 * @phpstan-type _UpgradeItem array{id: string, function: string, params?: list<mixed>, hidden?: bool, description?: string, result?: string, error_description?: string}
 * @phpstan-type _UpgradeList array<string, array<_UpgradeItem>>
 * @phpstan-type _UpgradeListCache array{list: array<_UpgradeItem>}
 */
class UpgradeModule extends Module {
    static function init($f3) {
        $f3->route('GET|POST /', 'SimpleID\Upgrade\UpgradeModule->info');
        $f3->route('POST /select', 'SimpleID\Upgrade\UpgradeModule->select');
        $f3->route('POST /apply [sync]', 'SimpleID\Upgrade\UpgradeModule->apply');
        $f3->route('POST /step [ajax]', 'SimpleID\Upgrade\UpgradeModule->applyStep');
        $f3->route('GET /complete', 'SimpleID\Upgrade\UpgradeModule->complete');
    }

    function beforeroute() {
        global $upgrade_access_check;

        parent::beforeroute();

        $auth = AuthManager::instance();
        if ($upgrade_access_check) {
            if (!$auth->isLoggedIn() || !$auth->getUser()->isAdministrator())
                $this->accessDenied();
        }

        $this->f3->set('upgrade_access_check', $upgrade_access_check);
    }

    /**
     * Displays the upgrade info page.
     */
    function info() {
        $tpl = Template::instance();
        
        $this->f3->set('upgrade_url', 'https://simpleid.org/documentation/getting-started/upgrading');

        $token = new SecurityToken();
        $this->f3->set('tk', $token->generate('upgrade_info', SecurityToken::OPTION_BIND_SESSION));
               
        $this->f3->set('title', $this->f3->get('intl.upgrade.upgrade_title'));
        $this->f3->set('page_class', 'is-dialog-page');
        $this->f3->set('layout', 'upgrade_info.html');
        
        print $tpl->render('page.html');
    }

    /**
     * Detects the current installed version of SimpleID, selects the individual upgrade
     * functions applicable to this upgrade and displays the upgrade
     * selection page.
     */
    function select() {
        global $upgrade_access_check;

        $token = new SecurityToken();
        if (($this->f3->exists('POST.tk') === false) || !$token->verify($this->f3->get('POST.tk'), 'upgrade_info')) {
            $this->f3->set('message', $this->f3->get('intl.common.invalid_tk'));
            $this->info();
            return;
        }

        $tpl = Template::instance();
        $store = StoreManager::instance();

        foreach ($store->list('upgrade') as $id) {
            $store->delete('upgrade', $id);
        }

        $list = $this->getUpgradeList();
        
        if (count($list) != 0) {
            $rand = new Random();

            $this->f3->set('tk', $token->generate('upgrade_selection', SecurityToken::OPTION_BIND_SESSION));

            $flattened_list = [];
            $display_list = [];
            foreach ($list as $component => $upgrades) {
                foreach ($upgrades as $upgrade) {
                    $flattened_list[] = $upgrade;

                    if (isset($upgrade['hidden']) && $upgrade['hidden']) continue;
                    $display_upgrade = [
                        'component' => $component,
                        'id' => isset($upgrade['id']) ? $upgrade['id'] : $upgrade['function']
                    ];
                    if (isset($upgrade['description'])) $display_upgrade['description'] = $upgrade['description'];

                    $display_list[] = $display_upgrade;
                }
            }

            $upgid = $rand->id();
            $store->save('upgrade', $upgid, [ 'list' => $flattened_list ], SIMPLEID_MEDIUM_TOKEN_EXPIRES_IN);
            $this->f3->set('upgid', $upgid);

            $this->f3->set('display_list', $display_list);
        }
        
        $this->f3->set('title', $this->f3->get('intl.upgrade.upgrade_title'));
        $this->f3->set('page_class', 'is-dialog-page');
        $this->f3->set('layout', 'upgrade_selection.html');
        
        print $tpl->render('page.html');
    }

    /**
     * Applies the upgrade.
     */
    function apply() {
        $token = new SecurityToken();
        if (($this->f3->exists('POST.tk') === false) || !$token->verify($this->f3->get('POST.tk'), 'upgrade_selection')) {
            $this->f3->set('message', $this->f3->get('intl.common.invalid_tk'));
            $this->info();
            return;
        }

        $tpl = Template::instance();

        $step = $token->generate([ 'upgid' => $this->f3->get('POST.upgid'), 'step' => 0 ], SecurityToken::OPTION_BIND_SESSION);
        $this->f3->set('step', $step);

        $this->f3->set('title', $this->f3->get('intl.upgrade.upgrade_title'));
        $this->f3->set('page_class', 'is-dialog-page');
        $this->f3->set('layout', 'upgrade_apply.html');
        
        print $tpl->render('page.html');
    }

    /**
     * Applies a single step of the upgrade.
     */
    function applyStep() {
        header('Content-Type: application/json');

        $store = StoreManager::instance();

        $token = new SecurityToken();
        if (!$this->f3->exists('POST.step')) {
            $this->f3->status(401);
            print json_encode([
                'status' => 'error',
                'error' => 'unauthorized',
                'error_description' => $this->f3->get('intl.common.unauthorized')
            ]);
            return;
        }
        
        $payload = $token->getPayload($this->f3->get('POST.step'));
        if ($payload == null) {
            $this->f3->status(401);
            print json_encode([
                'status' => 'error',
                'error' => 'unauthorized',
                'error_description' => $this->f3->get('intl.common.unauthorized')
            ]);
            return;
        }

        $upgid = $payload['upgid'];

        /** @var int $step */
        $step = $payload['step'];

        /** @var ?_UpgradeListCache $upgrades */
        $upgrades = $store->load('upgrade', $payload['upgid']);

        if ($upgrades == null) {
            $this->f3->status(500);
            print json_encode([
                'status' => 'error',
                'error' => 'upgrade_error',
                'error_description' => $this->f3->get('intl.upgrade.upgrade_not_found')
            ]);
            return;
        }

        $upgrade = $upgrades['list'][$step];
        $function = $upgrade['function'];
        $params = (isset($upgrade['params'])) ? $upgrade['params'] : [];

        try {
            $upgrades['list'][$step]['result'] = $this->f3->call($function, $params);    
        } catch (\Throwable $e) {
            $this->f3->status(500);
            print json_encode([
                'status' => 'error',
                'error' => 'upgrade_error',
                'error_description' => $e->getMessage()
            ]);
            return;
        }

        $store->save('upgrade', $upgid, $upgrades, SIMPLEID_MEDIUM_TOKEN_EXPIRES_IN);
        
        $next = $token->generate([ 'upgid' => $upgid, 'step' => $step + 1 ], SecurityToken::OPTION_BIND_SESSION);
        if ($step < count($upgrades['list']) - 1) {
            print json_encode([
                'status' => 'next',
                'next' => $next,
                'progress' => $this->f3->format('{0,number,percent}', ($step + 1) / count($upgrades['list']))
            ]);
        } else {
            print json_encode([
                'status' => 'complete',
                'redirect' => 'complete?tk=' . rawurlencode($next)
            ]);
        }
    }

    /**
     * Applies the upgrade.
     */
    function complete() {
        global $upgrade_access_check;
        
        $tpl = Template::instance();
        $store = StoreManager::instance();

        $token = new SecurityToken();
        if (!$this->f3->exists('GET.tk')) {
            $this->fatalError($this->f3->get('intl.common.invalid_tk'), 401);
            return;
        }

        $payload = $token->getPayload($this->f3->get('GET.tk'));
        if ($payload == null) {
            $this->fatalError($this->f3->get('intl.common.invalid_tk'), 401);
            return;
        }

        $upgid = $payload['upgid'];
        
        /** @var ?_UpgradeListCache|false $upgrades */
        $upgrades = $store->load('upgrade', $upgid);
        foreach ($store->list('upgrade') as $id) {
            $store->delete('upgrade', $id);
        }

        if ($upgrades == null) {
            return $this->fatalError($this->f3->get('intl.upgrade.upgrade_not_found'));
        }

        $results = [];
        foreach ($upgrades['list'] as $upgrade) {
            $results[] = [ 
                'id' => isset($upgrade['id']) ? $upgrade['id'] : $upgrade['function'],
                'result' => $upgrade['result']
            ];
        }

        $this->f3->set('results', $results);
                
        $this->f3->set('title', $this->f3->get('intl.upgrade.upgrade_title'));
        $this->f3->set('page_class', 'is-dialog-page');
        $this->f3->set('layout', 'upgrade_results.html');
        
        print $tpl->render('page.html');
    }

    /**
     * Displays a page notifying the user that he or she does not have permission to
     * run the upgrade script.
     */
    protected function accessDenied() {
        $tpl = Template::instance();

        $this->f3->set('upgrade_url', 'https://simpleid.org/docs/2/upgrading/#upgrade');
        
        $this->f3->set('title', $this->f3->get('intl.common.access_denied'));
        $this->f3->set('layout', 'upgrade_access_denied.html');
        print $tpl->render('page.html');
        exit;
    }

    /**
     * Detects the currently installed version of SimpleID components.
     *
     * These are taken from the `version` application setting.
     *
     * @return array<string, string> an array of component names and
     * version numbers
     */
    protected function getVersions() {
        $store = StoreManager::instance();

        /** @var array<string, string>|string|null $versions */
        $versions = $store->getSetting('version');
        if ($versions == null) {
            return [ 'core' => SIMPLEID_VERSION ];
        } elseif (is_string($versions)) {
            return [ 'core' => $versions ];
        }
        return $versions;
    }

    /**
     * Sets the current version of a component.
     *
     * @param string $component the component to set the version for
     * @param string $version the version to set
     * @return string
     */
    public function setVersion($component, $version) {
        $store = StoreManager::instance();

        $versions = $this->getVersions();
        $versions[$component] = $version;

        $store->setSetting('version', $versions);
        return "Updated version of $component to $version";
    }

    /**
     * Selects the upgrade functions applicable for this upgrade.
     *
     * The upgrade functions are specified by the `upgradeList`
     * hook.  This variable is an associative array containing version numbers
     * as keys and an array of upgrade function names as values.  This function
     * merges all the upgrade function names of the version between the current
     * installed version and the upgraded version.
     *
     * @return _UpgradeList an array of strings, containing the list of upgrade functions
     * to call.  The functions should be called in the same order as they appear
     * in this array
     */
    protected function getUpgradeList(): array {
        $event = new BaseDataCollectionEvent('upgrade_list', BaseDataCollectionEvent::MERGE_RECURSIVE);
        \Events::instance()->dispatch($event);
        $upgrade_data = $event->getResults();

        $current_versions = $this->getVersions();

        /** @var _UpgradeList $list */
        $list = [];

        foreach($upgrade_data as $component => $upgrades) {
            // Sorts versions from oldest to newest
            $target_versions = array_keys($upgrades);
            $target_versions = Semver::sort($target_versions);

            if (!isset($current_versions[$component])) $current_versions[$component] = '0.0';

            foreach ($target_versions as $target_version) {
                if (Comparator::lessThan($current_versions[$component], $target_version)) {
                    if (!isset($list[$component])) $list[$component] = [];
                    $list[$component] = array_merge($list[$component], $upgrades[$target_version]);
                    
                    $list[$component][] = [
                        'function' => 'SimpleID\Upgrade\UpgradeModule->setVersion',
                        'params' => [ $component, $target_version ],
                        'hidden' => true
                    ];
                }
            }
        }
        
        return $list;
    }

    /**
     * @see SimpleID\Store\StoreManager::initStores();
     * @return void
     */
    public function onStoreCollectionEvent(StoreCollectionEvent $event) {
        $event->addType('upgrade', expirable: true);
    }

    public function onUpgradeList(BaseDataCollectionEvent $event) {
        $event->addResult(Yaml::parseFile(__DIR__ . '/upgrade.yml'));
    }
}


?>

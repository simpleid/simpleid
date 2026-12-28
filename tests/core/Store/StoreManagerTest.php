<?php

namespace SimpleID\Store;

use PHPUnit\Framework\TestCase;

/**
 * Tests StoreManager, using a store which keeps its items in memory.
 */
class StoreManagerTest extends TestCase {
    const VALUE_TYPE = 'test_manager_value';
    const OBJECT_TYPE = 'test_manager_object';

    /** @var StoreManagerTestStore */
    private static $store;

    public static function setUpBeforeClass(): void {
        \Listeners::instance()->on(StoreCollectionEvent::class, function (StoreCollectionEvent $event): void {
            $store = new StoreManagerTestStore();
            $event->addStore($store, 'user', StoreCollectionEvent::DEFAULT_WEIGHT,
                StoreManager::CAPABILITY_DIRECTORY | StoreManager::CAPABILITY_READ);
            $event->addStore($store, 'client', StoreCollectionEvent::DEFAULT_WEIGHT, StoreManager::CAPABILITY_ALL);
            $event->addStore($store, 'keyvalue', StoreCollectionEvent::DEFAULT_WEIGHT, StoreManager::CAPABILITY_ALL);
            $event->addType(self::OBJECT_TYPE, classes: [ StoreManagerTestItem::class ]);
            self::$store = $store;
        });

        StoreManager::instance()->initStores();
    }

    public function testPlainValues() {
        $manager = StoreManager::instance();

        $manager->save(self::VALUE_TYPE, 'alpha', [ 'a' => 1 ]);
        $this->assertTrue($manager->exists(self::VALUE_TYPE, 'alpha'));
        $this->assertSame([ 'a' => 1 ], $manager->load(self::VALUE_TYPE, 'alpha'));

        $this->assertNull($manager->load(self::VALUE_TYPE, 'missing'));
        $this->assertFalse($manager->exists(self::VALUE_TYPE, 'missing'));
        $manager->save(self::VALUE_TYPE, 'no', false);
        $manager->save(self::VALUE_TYPE, 'zero', 0);
        $this->assertFalse($manager->load(self::VALUE_TYPE, 'no', 'default'));
        $this->assertSame(0, $manager->load(self::VALUE_TYPE, 'zero', 'default'));

        $manager->delete(self::VALUE_TYPE, 'alpha');
        $this->assertNull($manager->load(self::VALUE_TYPE, 'alpha'));

        // An item type without a store of its own is handled by the keyvalue store
        $this->assertTrue($manager->hasStore(self::VALUE_TYPE, StoreManager::CAPABILITY_READ));
    }

    public function testMagicMethods() {
        $manager = StoreManager::instance();

        $manager->saveTestManagerValue('magic', 'a value');
        $this->assertSame('a value', $manager->loadTestManagerValue('magic'));

        // Values are stored through the keyvalue store
        $this->assertSame('a value', self::$store->items[self::VALUE_TYPE]['magic']);
    }

    public function testStorableItems() {
        $manager = StoreManager::instance();

        // A saved item is cached, so the same object is returned
        $item = new StoreManagerTestItem([ 'name' => 'One' ], 'one');
        $manager->save(self::OBJECT_TYPE, $item);
        $this->assertSame($item, $manager->load(self::OBJECT_TYPE, 'one'));
        $this->assertSame($item, self::$store->items[self::OBJECT_TYPE]['one']);

        // An item read from the store has its identifier set
        self::$store->items[self::OBJECT_TYPE]['two'] = new StoreManagerTestItem([ 'name' => 'Two' ]);
        $loaded = $manager->load(self::OBJECT_TYPE, 'two');
        $this->assertInstanceOf(StoreManagerTestItem::class, $loaded);
        $this->assertSame('two', $loaded->getStoreID());

        // An item can be deleted by its identifier or by the object
        $manager->delete(self::OBJECT_TYPE, 'two');
        $this->assertNull($manager->load(self::OBJECT_TYPE, 'two'));
        $manager->delete(self::OBJECT_TYPE, $item);
        $this->assertNull($manager->load(self::OBJECT_TYPE, 'one'));
    }

    public function testSettings() {
        $manager = StoreManager::instance();

        $manager->setSetting('test_manager_setting', [ 'a' => 'b' ]);
        $this->assertSame([ 'a' => 'b' ], $manager->getSetting('test_manager_setting'));

        $manager->deleteSetting('test_manager_setting');
        $this->assertNull($manager->getSetting('test_manager_setting', null));
        $this->assertSame('default', $manager->getSetting('test_manager_setting', 'default'));
    }
}

/**
 * A store which keeps its items in memory.
 */
class StoreManagerTestStore implements WriteableStoreInterface {
    /** @var array<string, array<string, mixed>> */
    public $items = [];

    public function onStoreCollectionEvent(StoreCollectionEvent $event): void {
    }

    public function find($type, $criteria, $value) {
        foreach ($this->items[$type] ?? [] as $id => $item) {
            if (is_array($item) && isset($item[$criteria]) && ($item[$criteria] == $value)) return (string)$id;
        }
        return null;
    }

    public function exists($type, $id) {
        return isset($this->items[$type][$id]);
    }

    public function read($type, $id) {
        return $this->items[$type][$id] ?? null;
    }

    public function write($type, $id, $value, $ttl = null) {
        $this->items[$type][$id] = $value;
    }

    public function delete($type, $id) {
        unset($this->items[$type][$id]);
    }

    public function gc() {}

    public function list($type) {
        return array_keys($this->items[$type]);
    }
}

/**
 * A storable object used in tests.
 */
class StoreManagerTestItem implements Storable {
    /** @var array<string, mixed> */
    public $data;

    /** @var string */
    public $id;

    /**
     * @param array<string, mixed> $data
     * @param string $id
     */
    public function __construct(array $data = [], string $id = '') {
        $this->data = $data;
        $this->id = $id;
    }

    public function getStoreType() {
        return 'test_manager_object';
    }

    public function getStoreID() {
        return $this->id;
    }

    public function setStoreID($id) {
        $this->id = $id;
    }

    public function getStoreData(): array {
        return $this->data;
    }

    public static function fromStoreData(array $data): static {
        return new static($data);
    }
}

?>

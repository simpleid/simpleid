<?php

namespace SimpleID\Store\Filesystem;

use PHPUnit\Framework\TestCase;
use SimpleID\Crypt\SecureString;
use SimpleID\Models\Client;
use SimpleID\Models\User;
use SimpleID\Protocols\OAuth\Authorization;
use SimpleID\Protocols\OAuth\OAuthClient;
use SimpleID\Protocols\OpenID\RelyingParty;
use SimpleID\Protocols\XRDS\XRDSServices;
use SimpleID\Store\Storable;
use SimpleID\Store\StoreException;
use SimpleID\Store\Serializer;
use SimpleID\Store\StoreManager;

/**
 * Tests the file system store.
 */
class FilesystemStoreTest extends TestCase {
    /** @var string */
    private $dir;

    /** @var FilesystemStore */
    private $store;

    protected function setUp(): void {
        \Base::instance()->set('CACHE', true);
        \Base::instance()->set('SERIALIZER', 'php');
        \Base::instance()->set('logger', new \Psr\Log\NullLogger());
        $_ENV['SIMPLEID_SECURE_SECRET'] = 'filesystem-store-test-secret';

        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'simpleid-store-test-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        $this->store = new FilesystemStore($this->dir);

        $serializer = Serializer::instance();
        $serializer->registerStorableTypes([
            'test_value' => ['version' => 1, 'expected_classes' => []],
            'test_object' => ['version' => 1, 'expected_classes' => [ FilesystemStoreTestItem::class ]],
            'test_migrated' => ['version' => 2, 'expected_classes' => [ FilesystemStoreTestItem::class ], 'migrate' => function ($data, $from_version): array {
            return [ 'migrated_from_version' => $from_version, 'value' => $data ];
        }],
            'user_cfg' => ['version' => 1, 'expected_classes' => [ User::class ]],
            'client' => ['version' => 1, 'expected_classes' => [ Client::class ]],
            'auth' => ['version' => 1, 'expected_classes' => [ Authorization::class ]],
        ]);
        StoreManager::instance()->addExpirableType('test_value');
    }

    protected function tearDown(): void {
        foreach (array_diff(scandir($this->dir), [ '.', '..' ]) as $file) {
            if (is_file($this->dir . DIRECTORY_SEPARATOR . $file)) unlink($this->dir . DIRECTORY_SEPARATOR . $file);
        }
        rmdir($this->dir);
    }

    public function testPlainValuesRoundTrip() {
        $this->store->write('test_value', 'string', 'a string');
        $this->store->write('test_value', 'array', [ 'a' => [ 1, 2 ], 'b' => true ]);
        $this->store->write('test_value', 'empty', []);

        $this->assertSame('a string', $this->store->read('test_value', 'string'));
        $this->assertSame([ 'a' => [ 1, 2 ], 'b' => true ], $this->store->read('test_value', 'array'));
        $this->assertSame([], $this->store->read('test_value', 'empty'));

        $this->assertTrue($this->store->exists('test_value', 'string'));
        $this->assertFalse($this->store->exists('test_value', 'missing'));
        $this->assertNull($this->store->read('test_value', 'missing'));
    }

    public function testSecureStringRoundTrip() {
        $secure = SecureString::fromPlaintext('a secret');
        $this->store->write('setting', 'key', $secure);

        $loaded = $this->store->read('setting', 'key');
        $this->assertInstanceOf(SecureString::class, $loaded);
        $this->assertSame($secure->__toString(), $loaded->__toString());
    }

    public function testStorableItemRoundTrip() {
        $item = new FilesystemStoreTestItem([ 'name' => 'Test' ]);
        $item->setStoreID('item');
        $this->store->write('test_object', 'item', $item);

        $loaded = $this->store->read('test_object', 'item');
        $this->assertInstanceOf(FilesystemStoreTestItem::class, $loaded);
        $this->assertSame([ 'name' => 'Test' ], $loaded->getStoreData());

        $this->assertSame('item', $loaded->getStoreID());
    }

    public function testFileHoldsJsonDocument() {
        $this->store->write('test_value', 'string', 'a value');

        $this->assertJsonDocument('string.test_value', [ 'version' => 1, 'id' => 'string', 'type' => 'test_value', 'data' => 'a value' ]);
    }

    public function testWriteLeavesOnlyTheStoreFileAndItsLockFile() {
        $this->store->write('test_value', 'string', 'a value');
        $this->store->write('test_value', 'string', 'another value');

        $this->assertSame([ 'string.test_value' ], $this->listFiles());
        $this->assertSame('another value', $this->store->read('test_value', 'string'));
    }

    public function testDelete() {
        $this->store->write('test_value', 'string', 'a value');
        $this->store->delete('test_value', 'string');

        $this->assertFalse($this->store->exists('test_value', 'string'));
        $this->assertNull($this->store->read('test_value', 'string'));

        // Deleting an item which does not exist is not an error
        $this->store->delete('test_value', 'missing');
    }

    public function testInvalidIdentifierIsRejected() {
        $this->expectException(\UnexpectedValueException::class);

        $this->store->write('test_value', 'a/b', 'a value');
    }

    public function testValueWhichCannotBeStoredIsRejected() {
        try {
            $this->store->write('test_value', 'bad', [ 'object' => new \DateTime() ]);
            $this->fail('A StoreException was expected');
        } catch (StoreException $e) {
            $this->assertSame([], $this->listFiles());
        }
    }

    public function testFind() {
        $this->store->write('test_value', 'alice', [ 'email' => 'alice@example.com', 'name' => 'Alice' ]);
        $this->store->write('test_value', 'bob@example.com', [ 'email' => 'bob@example.com' ]);

        $this->assertSame('alice', $this->store->find('test_value', 'email', 'alice@example.com'));

        // Identifiers which are percent-encoded in file names are returned decoded
        $this->assertSame('bob@example.com', $this->store->find('test_value', 'email', 'bob@example.com'));

        $this->assertNull($this->store->find('test_value', 'email', 'carol@example.com'));
    }

    public function testExpiry() {
        $this->store->write('test_value', 'expiry', 'value', 1);
        sleep(2);
        $value = $this->store->read('test_value', 'expiry');
        $this->assertNull($value);
    }

    public function testCorruptFileIsMovedAside() {
        $file = $this->path('bad.test_value');
        file_put_contents($file, '{"version":1,"type":');

        $this->assertNull($this->store->read('test_value', 'bad'));
        $this->assertFileDoesNotExist($file);

        // The file is renamed aside, and never deleted
        $moved = array_values(array_filter($this->listFiles(), fn($name) => str_starts_with($name, 'bad.test_value.corrupt.')));
        $this->assertCount(1, $moved);

        // The item no longer exists, so it is not read again
        $this->assertFalse($this->store->exists('test_value', 'bad'));
    }

    public function testDocumentForAnotherItemTypeIsMovedAside() {
        $file = $this->path('other.test_value');
        file_put_contents($file, '{"version":1,"type":"setting","data":1}');

        $this->assertNull($this->store->read('test_value', 'other'));
        $this->assertFileDoesNotExist($file);
    }

    public function testFileWithLaterVersionIsQuarantined() {
        $file = $this->path('later.test_value');
        $json = '{"version":2,"type":"test_value","data":"a value"}';
        file_put_contents($file, $json);

        $result = $this->store->read('test_value', 'later');
        $this->assertNull($result);

        $this->assertFalse(file_exists($file));
    }

    public function testFileWithEarlierVersionIsMigratedOnRead() {
        $file = $this->path('earlier.test_migrated');
        file_put_contents($file, '{"version":1,"type":"test_migrated","data":"a value"}');

        $this->assertSame([ 'migrated_from_version' => 1, 'value' => 'a value' ], $this->store->read('test_migrated', 'earlier'));

        // The migrated document is written back
        $this->assertJsonDocument('earlier.test_migrated',
            [ 'version' => 2, 'type' => 'test_migrated', 'data' => [ 'migrated_from_version' => 1, 'value' => 'a value' ] ]);
    }

    public function testLegacyFilesAreImportedOnFirstRead() {
        // Settings: a string, an array, and an encrypted key
        file_put_contents($this->path('version.setting'), serialize('2.0.0'));
        file_put_contents($this->path('scopes.setting'), serialize([ 'openid', 'profile' ]));
        file_put_contents($this->path('site-token.setting'),
            $this->legacyObject(SecureString::class, [ 'ciphertext' => SecureString::fromPlaintext('a key')->__toString() ]));

        $this->assertSame('2.0.0', $this->store->read('setting', 'version'));
        $this->assertSame([ 'openid', 'profile' ], $this->store->read('setting', 'scopes'));

        $loaded_key = $this->store->read('setting', 'site-token');
        $this->assertInstanceOf(SecureString::class, $loaded_key);
        $this->assertSame('a key', $loaded_key->toPlaintext());

        // Every file has been rewritten as a JSON document
        foreach ($this->listFiles() as $name) {
            if (str_ends_with($name, '.converted')) continue;
            $this->assertStringStartsWith('{', file_get_contents($this->path($name)), $name . ' was not imported');
        }
    }

    public function testLegacyFileWhichCannotBeImportedIsLeftUnchanged() {
        // A class which is not permitted
        file_put_contents($this->path('unknown.setting'), serialize(new \DateTime()));

        try {
            $this->expectException(StoreException::class);
            $this->store->read('setting', 'unknown');
        } finally {
            $this->assertStringStartsWith('O:8:"DateTime"', file_get_contents($this->path('unknown.setting')));
        }        

        // Data which cannot be read
        file_put_contents($this->path('broken.setting'), 'not serialised data');
        try {
            $this->assertNull($this->store->read('setting', 'broken'));
        } finally {
            $this->assertSame('not serialised data', file_get_contents($this->path('broken.setting')));
        }
    }

    private function path(string $file): string {
        return $this->dir . DIRECTORY_SEPARATOR . $file;
    }

    /**
     * @return array<string>
     */
    private function listFiles(): array {
        $files = array_values(array_diff(scandir($this->dir), [ '.', '..' ]));
        sort($files);
        return $files;
    }

    private function assertJsonDocument(string $file, array $expected): void {
        $raw = file_get_contents($this->path($file));
        $this->assertIsString($raw);
        $this->assertStringStartsWith('{', $raw);
        $this->assertSame($expected, json_decode($raw, true, 512, JSON_THROW_ON_ERROR));
    }

    /**
     * Returns an object in the form written by PHP serialisation when the
     * class defines __serialize(): the properties are named without the
     * mangling used for protected and private properties.
     *
     * @param string $class the class of the object
     * @param array<string, mixed> $properties the properties
     */
    private function legacyObject(string $class, array $properties): string {
        $payload = '';
        foreach ($properties as $name => $value) {
            $payload .= serialize((string)$name) . serialize($value);
        }
        return 'O:' . strlen($class) . ':"' . $class . '":' . count($properties) . ':{' . $payload . '}';
    }
}

/**
 * A storable object used in tests.
 */
class FilesystemStoreTestItem implements Storable {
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
        return 'test_object';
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

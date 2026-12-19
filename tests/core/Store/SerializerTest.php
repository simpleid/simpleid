<?php

namespace SimpleID\Store;

use PHPUnit\Framework\TestCase;
use SimpleID\Crypt\SecureString;

/**
 * Tests the JSON store document format.
 */
class SerializerTest extends TestCase {
    const PLAIN_TYPE = 'test_plain';
    const OBJECT_TYPE = 'test_object';
    const MIGRATED_TYPE = 'test_migrated';
    const UNMIGRATED_TYPE = 'test_unmigrated';

    /** @var Serializer */
    private $serializer;

    protected function setUp(): void {
        $this->serializer = Serializer::instance();
        $this->serializer->registerStorableTypes([
            self::PLAIN_TYPE => ['version' => 1, 'expected_classes' => []],
            self::OBJECT_TYPE => ['version' => 1, 'expected_classes' => [ StoreSerializerTestItem::class ]],
            self::MIGRATED_TYPE => ['version' => 3, 'expected_classes' => [], 'migrate' => function ($data, $from_version): array {
            return array_merge(is_array($data) ? $data : [], [ 'migrated_from_' . $from_version => true ]);
        }],
            self::UNMIGRATED_TYPE => ['version' => 2, 'expected_classes' => []],
        ]);

        $_ENV['SIMPLEID_SECURE_SECRET'] = 'store-serializer-test-secret';
    }

    public function testScalarValuesRoundTrip() {
        foreach ( [ 'a string', '', 0, 42, -1, 1.5, true, false, null ] as $value) {
            $this->assertSame($value, $this->roundTrip(self::PLAIN_TYPE, 'test', $value));
        }
    }

    public function testArraysRoundTrip() {
        $value = [
            'list' => [ 1, 2, 3 ],
            'empty' => [],
            'nested' => [ 'deeper' => [ 'key' => 'value' ] ],
            'unicode' => 'Ångström — 測試',
            'url' => 'https://example.com/a/b'
        ];

        $this->assertSame($value, $this->roundTrip(self::PLAIN_TYPE, 'test', $value));
    }

    public function testDocumentLayout() {
        $json = $this->serializer->encode(self::PLAIN_TYPE, 'test', 'a value');

        $this->assertStringStartsWith('{', $json);
        $this->assertSame([ 'version' => 1, 'id' => 'test', 'type' => self::PLAIN_TYPE, 'data' => 'a value' ], json_decode($json, true));
    }

    public function testStableObjectRoundTrip() {
        $item = new StoreSerializerTestItem([ 'name' => 'Test', 'tags' => [ 'a', 'b' ] ]);
        $item->setStoreID('item');

        $json = $this->serializer->encode(self::OBJECT_TYPE, 'test', $item);
        $document = json_decode($json, true);
        $this->assertSame(StoreSerializerTestItem::class, $document['class']);
        $this->assertSame($item->getStoreData(), $document['data']);

        $loaded = $this->roundTrip(self::OBJECT_TYPE, 'test', $item);
        $this->assertInstanceOf(StoreSerializerTestItem::class, $loaded);
        $this->assertSame($item->getStoreData(), $loaded->getStoreData());
    }

    public function testSecureStringIsTagged() {
        $secure = SecureString::fromPlaintext('a secret');

        $json = $this->serializer->encode(self::PLAIN_TYPE, 'test', $secure);
        $document = json_decode($json, true);
        $this->assertSame([ '!secure_string' => $secure->__toString() ], $document['data']);

        $loaded = $this->roundTrip(self::PLAIN_TYPE, 'test', $secure);
        $this->assertInstanceOf(SecureString::class, $loaded);
        $this->assertSame($secure->__toString(), $loaded->__toString());
    }

    public function testPlainObjectIsRejected() {
        $this->expectException(StoreException::class);
        $this->expectExceptionMessage('data.foo.bar');

        $this->serializer->encode(self::PLAIN_TYPE, 'test', [ 'foo' => [ 'bar' => new \DateTime() ] ]);
    }

    public function testTopLevelPlainObjectIsRejected() {
        $this->expectException(StoreException::class);

        $this->serializer->encode(self::PLAIN_TYPE, 'test', new \DateTime());
    }

    public function testUnregisteredStorableClassIsRejected() {
        $this->expectException(StoreException::class);

        $this->serializer->encode(self::PLAIN_TYPE, 'test', new StoreSerializerTestItem([]));
    }

    public function testInvalidUtf8IsRejected() {
        $this->expectException(StoreException::class);

        $this->serializer->encode(self::PLAIN_TYPE, 'test', [ 'foo' => "invalid \xC3\x28" ]);
    }

    public function testUnregisteredClassCannotBeRead() {
        $this->expectException(StoreException::class);

        $this->serializer->parse(self::PLAIN_TYPE, '{"version":1,"type":"' . self::PLAIN_TYPE . '","class":"\\\\DateTime","data":{}}');
    }

    public function testInvalidDocumentsAreRejected() {
        // Not JSON
        try {
            $this->serializer->parse(self::PLAIN_TYPE, 'not json');
            $this->fail('A JsonException was expected');
        } catch (\JsonException $e) {
            $this->assertInstanceOf(\JsonException::class, $e);
        }

        // Not a JSON object
        $this->assertDocumentIsRejected('[]');
        // No version
        $this->assertDocumentIsRejected('{"type":"' . self::PLAIN_TYPE . '","data":1}');
        // No data
        $this->assertDocumentIsRejected('{"version":1,"type":"' . self::PLAIN_TYPE . '"}');
        // Another item type
        $this->assertDocumentIsRejected('{"version":1,"type":"other","data":1}');
        // A class, but no data
        $this->assertDocumentIsRejected('{"version":1,"type":"' . self::OBJECT_TYPE . '","class":"' . addcslashes(StoreSerializerTestItem::class, '\\') . '"}');
    }

    public function testLaterVersionIsRejected() {
        $this->expectException(StoreException::class);
        $this->serializer->parse(self::PLAIN_TYPE, '{"version":2,"id":"test","type":"' . self::PLAIN_TYPE . '","data":1}');
    }

    public function testEarlierVersionIsMigrated() {
        $document = $this->serializer->parse(self::MIGRATED_TYPE,
            '{"version":1,"id":"test","type":"' . self::MIGRATED_TYPE . '","data":{"original":true}}');
        $this->assertTrue($this->serializer->needsMigration(self::MIGRATED_TYPE, $document));

        $document = $this->serializer->migrate(self::MIGRATED_TYPE, $document);
        $this->assertSame(3, $document['version']);
        $this->assertSame([ 'original' => true, 'migrated_from_1' => true ], $document['data']);
        $this->assertFalse($this->serializer->needsMigration(self::MIGRATED_TYPE, $document));

        // A document which is already at the current version is returned unchanged
        $this->assertSame($document, $this->serializer->migrate(self::MIGRATED_TYPE, $document));
    }

    public function testMigrationWithoutMigrationFunctionIsRejected() {
        $document = $this->serializer->parse(self::UNMIGRATED_TYPE, '{"version":1,"type":"' . self::UNMIGRATED_TYPE . '","data":1}');

        $this->expectException(StoreException::class);
        $this->serializer->migrate(self::UNMIGRATED_TYPE, $document);
    }

    private function roundTrip(string $type, $id, $value) {
        return $this->serializer->hydrate($type, $this->serializer->parse($type, $this->serializer->encode($type, $id, $value)));
    }

    private function assertDocumentIsRejected(string $json): void {
        try {
            $this->serializer->parse(self::PLAIN_TYPE, $json);
            $this->fail('A StoreException was expected for ' . $json);
        } catch (StoreException $e) {
            $this->assertInstanceOf(StoreException::class, $e);
        }
    }
}

/**
 * A storable object used in tests.
 */
class StoreSerializerTestItem implements Storable {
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

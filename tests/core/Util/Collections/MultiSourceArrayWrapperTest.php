<?php

namespace SimpleID\Util\Collections;

use PHPUnit\Framework\TestCase;

class MultiSourceArrayWrapperTest extends TestCase {

    protected function getReadOnlyTestData() {
        return [
            'a' => 'A',
            'b' => [
                'ba' => 'BA',
                'bb' => [ 'BB0', 'BB1' ],
                'bc' => [
                    'bca' => 'BCA'
                ]
            ]
        ];
    }

    protected function getValidWriteData() {
        return [
            'b' => [
                'bc' => [ 'bcb' => 'BCB' ],
                'bd' => 'BD'
            ],
            'c' => 'C'
        ];
    }

    protected function getMixedWriteData() {
        return [
            'a' => 'invalid',
            'b' => [
                'ba' => 'invalid',
                'bc' => [
                    'bca' => 'invalid',
                    'bcb' => 'valid'
                ],
                'bd' => 'valid',
                'be' => 'new'
            ],
            'd' => 'new'
        ];
    }

    protected function getTestWrapper() {
        $wrapper = new MultiSourceArrayWrapper($this->getReadOnlyTestData(), true);
        $wrapper->loadData($this->getValidWriteData());
        return $wrapper;
    }


    function testGet() {
        $wrapper = $this->getTestWrapper();

        $this->assertEquals('A', $wrapper->get('a'));
        $this->assertEquals('BA', $wrapper->get('b.ba'));
        $this->assertEquals('BB1', $wrapper->get('b.bb.1'));
        $this->assertEquals('BCA', $wrapper->get('b.bc.bca'));
        $this->assertEquals('C', $wrapper->get('c'));
        $this->assertEquals('BD', $wrapper->get('b.bd'));
        $this->assertEquals('BCB', $wrapper->get('b.bc.bcb'));
        $this->assertNull($wrapper->get('invalid'));
        $this->assertNull($wrapper->get('b.ba.invalid'));
    }

    function testReadOnlyFlag() {
        $wrapper = $this->getTestWrapper();

        $this->assertTrue($wrapper->isReadOnly('a'));
        $this->assertTrue($wrapper->isReadOnly('b.ba'));
        $this->assertTrue($wrapper->isReadOnly('b.bb'));
        $this->assertTrue($wrapper->isReadOnly('b.bc.bca'));
        $this->assertFalse($wrapper->isReadOnly('c'));
        $this->assertFalse($wrapper->isReadOnly('b.bd'));
        $this->assertFalse($wrapper->isReadOnly('b.bc.bcb'));
    }

    function testReadOnlyGuardSet() {
        $wrapper = $this->getTestWrapper();;

        $this->expectException(ReadOnlyException::class);
        $wrapper->set('a', 'overwrite');
    }

    function testReadOnlyGuardDeepSet() {
        $wrapper = $this->getTestWrapper();;

        $this->expectException(ReadOnlyException::class);
        $wrapper->set('b.ba', 'overwrite');
    }

    function testGuardOffsetSet() {
        $wrapper = $this->getTestWrapper();;

        $this->expectException(ReadOnlyException::class);
        $wrapper['a'] = 'overwrite';
    }

    function testGuardAppend() {
        $wrapper = $this->getTestWrapper();

        $this->expectException(ReadOnlyException::class);
        $wrapper->append('b.bb', 'overwrite');
    }

    function testGuardLoadDataThrowOnReadOnly() {
        $wrapper = $this->getTestWrapper();

        $this->expectException(ReadOnlyException::class);
        $wrapper->loadData($this->getMixedWriteData(), false, true);
    }

    function testGuardLoadDataIgnore() {
        $wrapper = $this->getTestWrapper();

        $wrapper->loadData($this->getMixedWriteData());

        // These attempted overwrites of read-only properties should be ignored
        $this->assertEquals('A', $wrapper->get('a'));
        $this->assertEquals('BA', $wrapper->get('b.ba'));
        $this->assertEquals('BCA', $wrapper->get('b.bc.bca'));

        // These overwrites of read-only properties should be successful
        $this->assertEquals('valid', $wrapper->get('b.bc.bcb'));
        $this->assertEquals('valid', $wrapper->get('b.bd'));

        // These new writes should be allowed
        $this->assertEquals('new', $wrapper->get('d'));
        $this->assertEquals('new', $wrapper->get('b.be'));
    }

    function testGuardLoadDataReadOnlyLeaf() {
        $wrapper = $this->getTestWrapper();

        # b.bc has read-only children. Should not replace with scalar
        $this->expectException(ReadOnlyException::class);
        $wrapper->loadData(['b' => ['bc' => 'invalid']], false, true);
    }

    function testGuardLoadDataReadOnlyLeafEmptyArray() {
        $wrapper = $this->getTestWrapper();

        # b.bc has read-only children. Should not replace with empty array
        $this->expectException(ReadOnlyException::class);
        $wrapper->loadData(['b' => ['bc' => []]], false, true);
    }

    function testLoadDataReadOnly() {
        $wrapper = $this->getTestWrapper();

        $wrapper->loadData(['e' => 'E'], true);
        $this->assertTrue($wrapper->isReadOnly('e'));
    }

    function testLoadDataWrapper() {
        $wrapper = new MultiSourceArrayWrapper(['b' => ['bf' => 'BF'], 'e' => 'E']);
        $wrapper->loadData($this->getTestWrapper());

        $this->assertFalse($wrapper->isReadOnly('e'));
        $this->assertTrue($wrapper->isReadOnly('a'));
        $this->assertTrue($wrapper->isReadOnly('b.ba'));
    }


}

?>
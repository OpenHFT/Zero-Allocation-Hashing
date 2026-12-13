/*
 * Copyright 2013-2025 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.hashing;

import com.sun.management.ThreadMXBean;
import org.junit.Test;

import java.lang.management.ManagementFactory;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

public class ReadOnlyBufferCapacityHashTest {
    private final LongHashFunction single = LongHashFunction.xx();
    private final LongTupleHashFunction tuple = LongTupleHashFunction.murmur_3();

    @Test
    public void readOnlyHeapSlicesCanHashThroughCapacity() {
        byte[] data = new byte[41];
        for (int i = 0; i < data.length; i++)
            data[i] = (byte) (31 + i);
        for (ByteOrder order : new ByteOrder[]{ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN}) {
            for (ByteBuffer parent : new ByteBuffer[]{ByteBuffer.wrap(data), directCopy(data)}) {
                ((Buffer) parent).position(7);
                ByteBuffer slice = parent.asReadOnlyBuffer().slice().order(order);
                ((Buffer) slice).position(1).mark().position(3).limit(5);
                assertRange(data, 7, slice, 2, 32);
                assertRange(data, 7, slice, 2, 3);
                assertRange(data, 7, slice, slice.capacity(), 0);
                assertEquals(single.hashBytes(data, 10, 2), single.hashBytes(slice));
                assertArrayEquals(tuple.hashBytes(data, 10, 2), tuple.hashBytes(slice));
                assertEquals(3, slice.position());
                assertEquals(5, slice.limit());
                assertEquals(order, slice.order());
                ((Buffer) slice).reset();
                assertEquals(1, slice.position());
            }
        }
    }

    @Test
    public void readOnlyHeapCapacityHashDoesNotAllocate() {
        byte[] data = new byte[64];
        for (int i = 0; i < data.length; i++)
            data[i] = (byte) (17 + i * 3);
        ByteBuffer parent = ByteBuffer.wrap(data);
        ((Buffer) parent).position(7);
        ByteBuffer slice = parent.asReadOnlyBuffer().slice().order(ByteOrder.BIG_ENDIAN);
        ((Buffer) slice).position(1).mark().position(3).limit(5);
        long[] tupleResult = tuple.newResultArray();
        long expectedSingle = single.hashBytes(data, 9, 48);
        long[] expectedTuple = tuple.hashBytes(data, 9, 48);

        long warm = hashLoop(slice, tupleResult, 20_000);
        assertEquals(expectedSingle, single.hashBytes(slice, 2, 48));
        assertArrayEquals(expectedTuple, tupleResult);

        ThreadMXBean bean = (ThreadMXBean) ManagementFactory.getThreadMXBean();
        long tid = Thread.currentThread().getId();
        bean.getThreadAllocatedBytes(tid);
        // Some Java 8 MXBeans allocate arrays for each counter read. Measure the probe alone.
        long probe = Long.MAX_VALUE;
        for (int sample = 0; sample < 16; sample++) {
            long startSample = bean.getThreadAllocatedBytes(tid);
            probe = Math.min(probe, bean.getThreadAllocatedBytes(tid) - startSample);
        }
        long before = bean.getThreadAllocatedBytes(tid);
        long acc = hashLoop(slice, tupleResult, 10_000);
        long after = bean.getThreadAllocatedBytes(tid);

        assertEquals(expectedSingle, single.hashBytes(slice, 2, 48));
        assertArrayEquals(expectedTuple, tupleResult);
        assertEquals(
                "Steady-state hashing beyond limit on a read-only heap buffer must not allocate (warm="
                        + warm + ", acc=" + acc + ")",
                0L, after - before - probe);
        assertEquals(3, slice.position());
        assertEquals(5, slice.limit());
        assertEquals(ByteOrder.BIG_ENDIAN, slice.order());
        ((Buffer) slice).reset();
        assertEquals(1, slice.position());
    }

    private long hashLoop(ByteBuffer slice, long[] tupleResult, int iterations) {
        long acc = 0L;
        for (int i = 0; i < iterations; i++) {
            acc ^= single.hashBytes(slice, 2, 48);
            tuple.hashBytes(slice, 2, 48, tupleResult);
            acc ^= tupleResult[0];
        }
        return acc;
    }

    private static ByteBuffer directCopy(byte[] data) {
        ByteBuffer buffer = ByteBuffer.allocateDirect(data.length);
        buffer.put(data);
        ((Buffer) buffer).clear();
        return buffer;
    }

    private void assertRange(byte[] data, int start, ByteBuffer slice, int offset, int length) {
        assertEquals(single.hashBytes(data, start + offset, length), single.hashBytes(slice, offset, length));
        assertArrayEquals(tuple.hashBytes(data, start + offset, length), tuple.hashBytes(slice, offset, length));
        long[] result = tuple.newResultArray();
        tuple.hashBytes(slice, offset, length, result);
        assertArrayEquals(tuple.hashBytes(data, start + offset, length), result);
    }
}

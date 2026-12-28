/*
 * Copyright 2013-2025 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.hashing;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.fail;

/**
 * Pins the exceptions thrown by the {@code off}/{@code len} overloads of {@link LongTupleHashFunction}.
 * <p>
 * The offsets are checked by {@code Util.checkArrayOffs}, which throws {@link IndexOutOfBoundsException}, as
 * {@link LongHashFunction} documents. Only an undersized {@code result} array gives
 * {@link IllegalArgumentException}.
 */
public class LongTupleHashFunctionSliceBoundsTest {

    private static final List<LongTupleHashFunction> FUNCTIONS =
            Arrays.asList(LongTupleHashFunction.xx128(), LongTupleHashFunction.murmur_3());

    private interface Call {
        void run(LongTupleHashFunction f, int off, int len, long[] result);
    }

    /** Each overload, called with a 2-element input, and with {@code result == null} meaning the allocating form. */
    private static final Call[] CALLS = {
            (f, off, len, r) -> {
                if (r == null) f.hashBooleans(new boolean[2], off, len);
                else f.hashBooleans(new boolean[2], off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashBytes(new byte[2], off, len);
                else f.hashBytes(new byte[2], off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashBytes(ByteBuffer.allocate(2), off, len);
                else f.hashBytes(ByteBuffer.allocate(2), off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashBytes(ByteBuffer.allocateDirect(2), off, len);
                else f.hashBytes(ByteBuffer.allocateDirect(2), off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashChars(new char[2], off, len);
                else f.hashChars(new char[2], off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashChars("ab", off, len);
                else f.hashChars("ab", off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashChars(new StringBuilder("ab"), off, len);
                else f.hashChars(new StringBuilder("ab"), off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashShorts(new short[2], off, len);
                else f.hashShorts(new short[2], off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashInts(new int[2], off, len);
                else f.hashInts(new int[2], off, len, r);
            },
            (f, off, len, r) -> {
                if (r == null) f.hashLongs(new long[2], off, len);
                else f.hashLongs(new long[2], off, len, r);
            },
    };

    private static final String[] NAMES = {
            "hashBooleans(boolean[])", "hashBytes(byte[])", "hashBytes(heap ByteBuffer)",
            "hashBytes(direct ByteBuffer)", "hashChars(char[])", "hashChars(String)",
            "hashChars(CharSequence)", "hashShorts(short[])", "hashInts(int[])", "hashLongs(long[])"
    };

    /** {off, len} pairs that are out of range for a 2-element input. */
    private static final int[][] BAD_SLICES = {
            {-1, 1}, {0, -1}, {1, 2}, {3, 0}, {Integer.MAX_VALUE, 1}
    };

    @Test
    public void badSliceThrowsIndexOutOfBounds() {
        for (LongTupleHashFunction f : FUNCTIONS) {
            for (int i = 0; i < CALLS.length; i++) {
                for (int[] s : BAD_SLICES) {
                    expectIoobe(f, i, s[0], s[1], f.newResultArray());
                }
            }
        }
    }

    @Test
    public void allocatingFormBadSliceThrowsIndexOutOfBounds() {
        for (LongTupleHashFunction f : FUNCTIONS) {
            for (int i = 0; i < CALLS.length; i++) {
                for (int[] s : BAD_SLICES) {
                    expectIoobe(f, i, s[0], s[1], null);
                }
            }
        }
    }

    @Test
    public void undersizedResultStillThrowsIllegalArgument() {
        for (LongTupleHashFunction f : FUNCTIONS) {
            for (int i = 0; i < CALLS.length; i++) {
                try {
                    CALLS[i].run(f, 0, 2, new long[1]);
                    fail(f + " " + NAMES[i] + " with long[1] should throw IllegalArgumentException");
                } catch (IllegalArgumentException expected) {
                    // documented
                }
            }
        }
    }

    @Test
    public void inRangeSliceDoesNotThrow() {
        for (LongTupleHashFunction f : FUNCTIONS) {
            for (int i = 0; i < CALLS.length; i++) {
                CALLS[i].run(f, 0, 2, f.newResultArray());
                CALLS[i].run(f, 1, 1, f.newResultArray());
                CALLS[i].run(f, 2, 0, null);
            }
        }
    }

    /**
     * The {@code ByteBuffer} overloads check {@code off + len} against {@code capacity()}, not {@code limit()}, as
     * the Javadoc says.
     */
    @Test
    public void byteBufferSliceIsCheckedAgainstCapacity() {
        for (LongTupleHashFunction f : FUNCTIONS) {
            final ByteBuffer bb = ByteBuffer.allocate(16);
            bb.limit(4);
            final long[] r = f.newResultArray();
            f.hashBytes(bb, 0, 8, r);
            assertArrayEquals(f.hashBytes(new byte[8]), r);
            assertArrayEquals(f.hashBytes(new byte[8]), f.hashBytes(bb, 0, 8));
            try {
                f.hashBytes(bb, 0, 17, f.newResultArray());
                fail(f + " hashBytes(ByteBuffer capacity 16, 0, 17) should throw IndexOutOfBoundsException");
            } catch (IndexOutOfBoundsException expected) {
                // documented
            }
        }
    }

    private static void expectIoobe(LongTupleHashFunction f, int call, int off, int len, long[] result) {
        final String what = f + " " + NAMES[call] + (result == null ? " allocating" : "")
                + " off=" + off + " len=" + len;
        try {
            CALLS[call].run(f, off, len, result);
            fail(what + " should throw IndexOutOfBoundsException");
        } catch (IndexOutOfBoundsException expected) {
            // documented
        } catch (RuntimeException e) {
            throw new AssertionError(what + " threw " + e + " instead of IndexOutOfBoundsException", e);
        }
    }
}

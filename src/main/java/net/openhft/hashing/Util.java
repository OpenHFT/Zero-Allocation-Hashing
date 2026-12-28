/*
 * Copyright 2013-2025 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.hashing;

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import sun.nio.ch.DirectBuffer;

import org.jetbrains.annotations.NotNull;

import static java.nio.ByteOrder.*;

final class Util {

    /* Known java.vm.name list:
     *
     *   HotSpot:
     *   - Java HotSpot(TM) xx-Bit Server VM
     *   - OpenJDK xx-Bit Server VM
     *
     *   J9:
     *   - Eclipse OpenJ9 VM
     *   - IBM J9 VM
     */
    static private boolean isHotSpotVM(@NotNull final String name) {
        return name.contains("HotSpot") || name.contains("OpenJDK");
    }
    static private boolean isJ9VM(@NotNull final String name) {
        return name.contains("Eclipse OpenJ9") || name.contains("IBM J9");
    }

    static private boolean isZing(@NotNull final String name) {
        return name.startsWith("Zing");
    }

    @NotNull
    static final StringHash VALID_STRING_HASH;
    static  {
        StringHash stringHash = null;
        try {
            final String vmName = System.getProperty("java.vm.name");
            if (isHotSpotVM(vmName) || isJ9VM(vmName) || isZing(vmName)) {
                final String javaVersion = System.getProperty("java.version");
                if (javaVersion.compareTo("1.7.0_06") >= 0) {
                    if (javaVersion.compareTo("1.9") >= 0) {
                        // JDK 9+
                        stringHash = ModernCompactStringHash.INSTANCE;
                    } else {
                        // JDK [1.7.0_06, 9)
                        stringHash = ModernHotSpotStringHash.INSTANCE;
                    }
                } else {
                    // JDK [1.7, 1.7.0_06)
                    stringHash = HotSpotPrior7u6StringHash.INSTANCE;
                }
            } else {
                // try to initialize this version anyway
                stringHash = HotSpotPrior7u6StringHash.INSTANCE;
            }
        } catch (final Throwable ignore) {
        } finally {
            if (null == stringHash) {
                VALID_STRING_HASH = UnknownJvmStringHash.INSTANCE;
            } else {
                VALID_STRING_HASH = stringHash;
            }
        }
    }

    private static final long BYTE_BUFFER_HB_OFFSET;
    private static final long BYTE_BUFFER_OFFSET_OFFSET;

    static {
        long hbOffset = -1L;
        long offsetOffset = -1L;
        try {
            final Field hbField = ByteBuffer.class.getDeclaredField("hb");
            final Field offsetField = ByteBuffer.class.getDeclaredField("offset");
            hbOffset = UnsafeAccess.UNSAFE.objectFieldOffset(hbField);
            offsetOffset = UnsafeAccess.UNSAFE.objectFieldOffset(offsetField);
        } catch (final Throwable ignore) {
            hbOffset = -1L;
            offsetOffset = -1L;
        }
        BYTE_BUFFER_HB_OFFSET = hbOffset;
        BYTE_BUFFER_OFFSET_OFFSET = offsetOffset;
    }

    static void checkArrayOffs(final int arrayLength, final int off, final int len) {
        if (len < 0 || off < 0 || off + len > arrayLength || off + len < 0)
            throw new IndexOutOfBoundsException();
    }

    static byte[] heapBufferArray(@NotNull final ByteBuffer input) {
        if (BYTE_BUFFER_HB_OFFSET < 0)
            return null;
        return (byte[]) UnsafeAccess.UNSAFE.getObject(input, BYTE_BUFFER_HB_OFFSET);
    }

    static int heapBufferArrayOffset(@NotNull final ByteBuffer input) {
        return UnsafeAccess.UNSAFE.getInt(input, BYTE_BUFFER_OFFSET_OFFSET);
    }

    static long getDirectBufferAddress(@NotNull final ByteBuffer buff) {
        return ((DirectBuffer)buff).address();
    }
}

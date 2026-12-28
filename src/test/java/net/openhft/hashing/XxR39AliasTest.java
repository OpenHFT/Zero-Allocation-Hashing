/*
 * Copyright 2013-2025 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.hashing;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * Verifies deprecated compatibility aliases {@link LongHashFunction#xx_r39()} and
 * {@link LongHashFunction#xx_r39(long)} delegate identically to {@code xx()} / {@code xx(long)}
 * across byte lengths 0..1024 (PR #84 follow-up test).
 */
public class XxR39AliasTest {

    private static byte[] payload(int len) {
        byte[] b = new byte[len];
        for (int i = 0; i < len; i++) {
            b[i] = (byte) (i * 31 + 7);
        }
        return b;
    }

    @Test
    @SuppressWarnings("deprecation")
    public void xxR39MatchesXxWithoutSeed() {
        LongHashFunction alias = LongHashFunction.xx_r39();
        LongHashFunction current = LongHashFunction.xx();
        for (int len = 0; len <= 1024; len++) {
            byte[] data = payload(len);
            assertEquals("length=" + len, current.hashBytes(data), alias.hashBytes(data));
        }
    }

    @Test
    @SuppressWarnings("deprecation")
    public void xxR39MatchesXxWithSeed() {
        long[] seeds = {0L, 1L, 42L, -1L, 0x9E3779B97F4A7C15L};
        for (long seed : seeds) {
            LongHashFunction alias = LongHashFunction.xx_r39(seed);
            LongHashFunction current = LongHashFunction.xx(seed);
            for (int len = 0; len <= 1024; len++) {
                byte[] data = payload(len);
                assertEquals("seed=" + seed + " length=" + len, current.hashBytes(data), alias.hashBytes(data));
            }
        }
    }
}

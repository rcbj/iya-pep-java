// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Rust reference's engine/value.rs unit tests. */
class ValueTest {
    private static String roundTrip(Type type, String text) {
        Values.Value value = Values.parse(type, text);
        return value == null ? null : Values.write(type, value);
    }

    @Test
    void canonicalForms() {
        assertEquals("1.0", roundTrip(Type.DOUBLE, "1"));
        assertEquals("-INF", roundTrip(Type.DOUBLE, "-INF"));
        assertEquals("1.5e-7", roundTrip(Type.DOUBLE, "1.5e-7"));
        assertEquals("P1DT2H0M0S", roundTrip(Type.DAY_TIME_DURATION, "P1DT2H"));
        assertEquals("-P1Y2M", roundTrip(Type.YEAR_MONTH_DURATION, "-P14M"));
        assertEquals("2002-03-22T08:23:47-05:00", roundTrip(Type.DATE_TIME, "2002-03-22T08:23:47-05:00"));
        assertEquals("08:23:47.5Z", roundTrip(Type.TIME, "08:23:47.5Z"));
        assertEquals("0FB7", roundTrip(Type.HEX_BINARY, "0fb7"));
        assertEquals("Zm9vYmE=", roundTrip(Type.BASE64_BINARY, "Zm9v\nYmE="));
        assertEquals("CN=Bob,O=Acme", roundTrip(Type.X500_NAME, "cn=Bob, o=Acme"));
        assertEquals("Bob@example.com", roundTrip(Type.RFC822_NAME, "Bob@EXAMPLE.com"));
    }

    @Test
    void rejectsBadLexicalForms() {
        Object[][] cases = {
            {Type.INTEGER, "1.0"},
            {Type.DOUBLE, "1e"},
            {Type.DATE, "2002-13-01"},
            {Type.DAY_TIME_DURATION, "P1DT"},
            {Type.DAY_TIME_DURATION, "PT"},
            {Type.YEAR_MONTH_DURATION, "P"},
            {Type.BOOLEAN, "yes"},
            {Type.BASE64_BINARY, "abc"},
            {Type.HEX_BINARY, "abc"},
            {Type.RFC822_NAME, "@x"},
        };
        for (Object[] c : cases) {
            assertNull(Values.parse((Type) c[0], (String) c[1]), c[0] + " " + c[1]);
        }
    }

    @Test
    void equalityRules() {
        Values.Value nan = Values.parse(Type.DOUBLE, "NaN");
        assertNotNull(nan);
        assertTrue(Values.equal(nan, nan));
        Values.Value a = Values.parse(Type.DATE_TIME, "2002-03-22T08:23:47");
        Values.Value b = Values.parse(Type.DATE_TIME, "2002-03-22T08:23:47Z");
        assertNull(Values.compare(a, b));
        assertFalse(Values.equal(a, b));
        Values.Value x = Values.parse(Type.X500_NAME, "CN=Bob,O=Acme");
        Values.Value y = Values.parse(Type.X500_NAME, "cn=bob, o=ACME");
        assertTrue(Values.equal(x, y));
    }

    @Test
    void calendarRoundTripAndMonthClamp() {
        for (long days : new long[] {-800_000, -1, 0, 1, 19_000, 2_000_000}) {
            long[] ymd = Values.civilFromDays(days);
            assertEquals(days, Values.daysFromCivil(ymd[0], ymd[1], ymd[2]));
        }
        Values.Value jan31 = Values.parse(Type.DATE, "2024-01-31");
        Values.Temporal t = ((Values.Value.TemporalVal) jan31).temporal();
        Values.Temporal feb = Values.addMonths(t, 1);
        assertNotNull(feb);
        assertArrayEquals(new long[] {2024, 2, 29}, new long[] {feb.year, feb.month, feb.day});
    }

    @Test
    void jsNumbers() {
        assertEquals("1", Values.jsNumber(1.0));
        assertEquals("1e+21", Values.jsNumber(1e21));
        assertEquals("100000000000000000000", Values.jsNumber(1e20));
        assertEquals("0.000001", Values.jsNumber(0.000001));
        assertEquals("-0.25", Values.jsNumber(-0.25));
    }
}

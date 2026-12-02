// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep.engine;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The Rust reference's engine/function.rs unit tests. */
class FunctionTest {
    private static final String X = "urn:oasis:names:tc:xacml:";

    @Test
    void identifiersResolveWithTheirVersions() {
        Func equal = Functions.lookup(X + "1.0:function:string-equal");
        assertNotNull(equal);
        assertEquals(Func.Kind.EQUAL, equal.kind);
        assertEquals(Type.STRING, equal.type);
        Func duration = Functions.lookup(X + "3.0:function:dayTimeDuration-equal");
        assertNotNull(duration);
        assertEquals(Func.Kind.EQUAL, duration.kind);
        assertNull(Functions.lookup(X + "1.0:function:dayTimeDuration-equal"));
        assertNull(Functions.lookup(X + "1.0:function:boolean-greater-than"));
        Func stringFrom = Functions.lookup(X + "3.0:function:string-from-dateTime");
        assertNotNull(stringFrom);
        assertEquals(Func.Kind.STRING_FROM, stringFrom.kind);
        assertEquals(Type.DATE_TIME, stringFrom.type);
        Func fromString = Functions.lookup(X + "3.0:function:dateTime-from-string");
        assertNotNull(fromString);
        assertEquals(Func.Kind.FROM_STRING, fromString.kind);
        assertEquals(Type.DATE_TIME, fromString.type);
        Func regexp = Functions.lookup(X + "2.0:function:ipAddress-regexp-match");
        assertNotNull(regexp);
        assertEquals(Func.Kind.REGEXP_MATCH, regexp.kind);
        assertNull(Functions.lookup(X + "1.0:function:no-such-thing"));
    }

    @Test
    void primitivesInsistOnOneValue() {
        Bag two = Bag.fromList(Type.INTEGER, List.of(int128(1), int128(2)));
        Bag one = Bag.one(Type.INTEGER, int128(1));
        Func equal = Functions.lookup(X + "1.0:function:integer-equal");
        assertThrows(Indet.class, () -> Functions.call(equal, List.of(one, two)));
        Func divide = Functions.lookup(X + "1.0:function:integer-divide");
        assertThrows(Indet.class, () -> Functions.call(divide, List.of(one, Bag.one(Type.INTEGER, int128(0)))));
        Bag max = Bag.one(Type.INTEGER, new Values.Value.Int(Values.I128_MAX));
        Func add = Functions.lookup(X + "1.0:function:integer-add");
        assertThrows(Indet.class, () -> Functions.call(add, List.of(max, one)));
    }

    private static Values.Value int128(long n) {
        return new Values.Value.Int(BigInteger.valueOf(n));
    }
}

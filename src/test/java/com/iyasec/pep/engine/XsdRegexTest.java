// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep.engine;

import com.google.re2j.Pattern;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Rust reference's {@code xsd_regex} tests, and what the regex crate accepts and refuses. */
class XsdRegexTest {
    private static boolean matches(String pattern, String subject) {
        Pattern compiled = XsdRegex.compile(pattern);
        assertNotNull(compiled, "refused: " + pattern);
        return XsdRegex.matches(compiled, subject);
    }

    /** Rust: {@code xsd_regex::tests::anchored_and_translated}. */
    @Test
    void anchoredAndTranslated() {
        Pattern re = XsdRegex.compile("bc");
        assertTrue(XsdRegex.matches(re, "bc") && !XsdRegex.matches(re, "abcd"));
        assertFalse(XsdRegex.matches(XsdRegex.compile("a|b"), "ab"));
        assertTrue(XsdRegex.matches(XsdRegex.compile("\\i\\c*"), "x-1"));
        assertNull(XsdRegex.compile("[a-z-[aeiou]]"));
    }

    /** The regex crate's {@code \d}, {@code \w} and {@code \s} are Unicode. */
    @Test
    void perlClassesAreUnicode() {
        assertTrue(matches("\\d", "٣"));
        assertTrue(matches("\\d", "3"));
        assertFalse(matches("\\D", "٣"));
        assertTrue(matches("\\w", "é"));
        assertTrue(matches("\\w", "Ⓐ"));
        assertTrue(matches("\\w", "Ⅳ"));
        assertTrue(matches("\\w", "̀"));
        assertTrue(matches("\\w", "‌"));
        assertTrue(matches("\\w", "_"));
        assertFalse(matches("\\W", "é"));
        assertFalse(matches("\\w", "-"));
        assertTrue(matches("\\s", " "));
        assertTrue(matches("\\s", " "));
        assertTrue(matches("\\s", "\u0085"));
        assertTrue(matches("\\s", "\u000b"));
        assertFalse(matches("\\S", " "));
        assertTrue(matches("[\\w-]+", "é-x"));
        assertTrue(matches("[^\\W]", "é"));
        assertFalse(matches("[^\\w]", "é"));
        assertTrue(matches("[\\S]", "é"));
        assertTrue(matches("[\\d]", "٣"));
        assertTrue(matches("[\\D]", "x"));
        assertTrue(matches("\\p{Lu}", "É"));
        assertTrue(matches("\\pL+", "Ωmega"));
        assertTrue(matches("(?i)é", "É"));
        assertTrue(matches("a.c", "a😀c"));
        assertFalse(matches(".", "\n"));
        assertTrue(matches(".", "\r"));
        // The XML name classes stay ASCII, as in the reference.
        assertFalse(matches("\\i", "é"));
        assertTrue(matches("\\I", "é"));
        assertTrue(matches("[\\I]", "é"));
        assertFalse(matches("[^\\I]", "é"));
    }

    /** What the regex crate refuses is refused here, so the function is Indeterminate. */
    @Test
    void whatTheRegexCrateRefusesIsRefused() {
        for (String refused : List.of(
                "(a)\\1", "\\0", "(?=a)a", "(?!b)a", "(?<=a)b", "(?<!a)b", "\\k<n>", "(?P=n)",
                "a{", "{", "a{x}", "a{,3}", "x{2,1}", "\\Q", "\\e", "\\h", "\\R", "\\X",
                "[a[b]]", "[[a]]", "[a&&b]", "[a--b]", "[a~~b]", "[a-z-[aeiou]]", "(?#c)", "(*)", "a|*", "[a", "\\")) {
            assertNull(XsdRegex.compile(refused), refused);
        }
        Func func = Func.regexp(Type.STRING);
        Indet indet = assertThrows(Indet.class, () -> Functions.call(func, List.of(
                Bag.one(Type.STRING, new Values.Value.Str("(a)\\1")),
                Bag.one(Type.STRING, new Values.Value.Str("aa")))));
        assertEquals(Status.PROCESSING_ERROR, indet.status);
        assertEquals("the regular expression is refused or invalid", indet.detail);
    }

    /** What the regex crate accepts is accepted, with its meaning. */
    @Test
    void whatTheRegexCrateAcceptsMeansTheSame() {
        // A repetition of a repetition is nested, never possessive: (a*)+a matches "aaa".
        assertTrue(matches("a*+a", "aaa"));
        assertTrue(matches("a++", "aaa"));
        assertTrue(matches("a?+", ""));
        assertTrue(matches("a{2}{3}", "aaaaaa"));
        assertFalse(matches("a{2}{3}", "aaaa"));
        assertTrue(matches("(a)*+", "aa"));
        assertTrue(matches("\\w{3}+", "abcdef"));
        assertTrue(matches("x*{2}", "xxx"));
        assertTrue(matches("a*??", "aa"));
        assertTrue(matches("[a]+?", "aa"));
        assertTrue(matches("(?<n>a)b", "ab"));
        assertTrue(matches("(?P<n>a)b", "ab"));
        assertTrue(matches("a}", "a}"));
        assertTrue(matches("}", "}"));
        assertTrue(matches("[]a]+", "]a"));
        assertTrue(matches("[^]a]", "b"));
        assertTrue(matches("[a-]+", "a-"));
        assertTrue(matches("[[:alpha:]]+", "abc"));
        assertTrue(matches("\\x41\\x{263a}", "A☺"));
        assertTrue(matches("\\x41+", "AA"));
        assertTrue(matches("a{1,3}", "aaa"));
        assertTrue(matches("a{2,}", "aaaa"));
        assertTrue(matches("a{0}b", "b"));
        assertTrue(matches("^*a", "a"));
        assertTrue(matches("(?i:ab)c", "ABc"));
        assertTrue(matches("\\.\\-\\^\\$\\{\\[\\]", ".-^${[]"));
        // The OASIS corpus's patterns.
        assertTrue(matches("J.* Hibbert", "Julius Hibbert"));
        assertTrue(matches("read|write", "write"));
        assertTrue(matches(" *This  is.* IT!  ", "   This  is IT!  "));
        assertFalse(matches("   This  is n*o*t* *IT!  ", "   This  is not IT"));
    }

    /** Patterns that backtrack exponentially in java.util.regex finish at once. */
    @Test
    void pathologicalPatternsRunInLinearTime() {
        String subject = "a".repeat(5_000) + "!";
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            assertFalse(matches("(a+)+", subject));
            assertFalse(matches("(a|a)*", subject));
            assertFalse(matches("(a|aa)+b", subject));
            assertFalse(matches("(\\w+\\s?)*", subject));
            assertFalse(matches("(.*a){20}", subject));
        });
    }
}

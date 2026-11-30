// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep.engine;

import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;

import java.util.ArrayDeque;
import java.util.function.IntPredicate;

/**
 * XML Schema regular expressions, translated for RE2/J.
 *
 * <p>The Rust reference compiles these with the {@code regex} crate; this
 * accepts what that crate accepts and matches as it matches:
 *
 * <ul>
 *   <li><b>Linear time.</b> RE2/J never backtracks, so no pattern takes
 *       exponential time on a crafted value, as {@code java.util.regex} could.
 *   <li><b>An XML Schema regex is anchored</b>: {@code bc} matches {@code bc}
 *       and not {@code abcd}. The pattern is wrapped as {@code ^(?:…)$}, so a
 *       top-level alternation cannot escape the anchors.
 *   <li>{@code \i}, {@code \I}, {@code \c} and {@code \C} (XML name
 *       characters) become ASCII classes, as in the reference engine.
 *   <li>{@code \d}, {@code \w}, {@code \s} and their negations are Unicode,
 *       as in the {@code regex} crate: {@code \d} is {@code Nd}, {@code \s} is
 *       {@code White_Space}, and {@code \w} is {@code Alphabetic}, the marks,
 *       {@code Nd}, {@code Pc} and {@code Join_Control}. RE2/J's own are ASCII,
 *       so they are written out as code point ranges.
 *   <li><b>Refused, as the {@code regex} crate refuses them</b>: a
 *       backreference or octal escape ({@code \1}, {@code \0}), lookaround,
 *       and a <code>{</code> that is not a counted repetition. Character
 *       class subtraction ({@code [a-z-[aeiou]]}), a nested class and the
 *       class set operators ({@code &&}, {@code --}, {@code ~~}) are refused
 *       rather than approximated. A refused pattern makes the function
 *       Indeterminate.
 *   <li>A repetition of a repetition ({@code a*+}, <code>a{2}{3}</code>) is
 *       a nested repetition, as in the {@code regex} crate, never a
 *       possessive quantifier. RE2/J refuses it written that way, so the
 *       first one is wrapped in a group. {@code (?<name>…)} becomes
 *       {@code (?P<name>…)}.
 * </ul>
 */
final class XsdRegex {
    private XsdRegex() {}

    private static final int MAX_CODE_POINT = 0x10FFFF;

    /** {@code \d}: Unicode decimal digits. */
    private static final String DIGIT = ranges(cp -> Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER);
    private static final String NOT_DIGIT = ranges(cp -> Character.getType(cp) != Character.DECIMAL_DIGIT_NUMBER);
    /** {@code \s}: the Unicode {@code White_Space} property. */
    private static final String SPACE = ranges(XsdRegex::whiteSpace);
    private static final String NOT_SPACE = ranges(cp -> !whiteSpace(cp));
    /** {@code \w}: the {@code regex} crate's Unicode word character. */
    private static final String WORD = ranges(XsdRegex::word);
    private static final String NOT_WORD = ranges(cp -> !word(cp));
    private static final String NAME_START = "A-Za-z_:";
    private static final String NOT_NAME_START = ranges(cp -> !nameStart(cp));
    private static final String NAME = "A-Za-z0-9_:.\\-";
    private static final String NOT_NAME = ranges(cp -> !nameChar(cp));

    /** Translates and compiles; {@code null} when the pattern is refused or invalid. */
    static Pattern compile(String pattern) {
        String translated = translate(pattern);
        if (translated == null) {
            return null;
        }
        try {
            return Pattern.compile(translated);
        } catch (PatternSyntaxException | IllegalArgumentException e) {
            return null;
        }
    }

    static boolean matches(Pattern pattern, String subject) {
        return pattern.matcher(subject).matches();
    }

    /** The RE2/J source for an XML Schema pattern; {@code null} when it is refused. */
    static String translate(String pattern) {
        if (pattern == null || hasClassSubtraction(pattern)) {
            return null;
        }
        return new Translator(pattern).run();
    }

    /** One pass over the pattern, outside and inside character classes. */
    private static final class Translator {
        private final String in;
        private final StringBuilder out = new StringBuilder();
        private final ArrayDeque<Integer> groups = new ArrayDeque<>();
        private int i;
        /** Where the last complete atom starts in {@code out}; -1 when there is none. */
        private int atom = -1;
        /** The last thing written was a repetition. */
        private boolean repeated;
        /** That repetition may still take a lazy {@code ?}. */
        private boolean lazyAllowed;

        Translator(String in) {
            this.in = in;
        }

        String run() {
            out.append("^(?:");
            while (i < in.length()) {
                char c = in.charAt(i);
                switch (c) {
                    case '\\' -> {
                        int start = out.length();
                        if (!escape(false)) {
                            return null;
                        }
                        atomAt(start);
                    }
                    case '[' -> {
                        int start = out.length();
                        if (!characterClass()) {
                            return null;
                        }
                        atomAt(start);
                    }
                    case '(' -> {
                        groups.push(out.length());
                        if (in.startsWith("(?<", i) && i + 3 < in.length()
                                && in.charAt(i + 3) != '=' && in.charAt(i + 3) != '!') {
                            out.append("(?P<");
                            i += 3;
                        } else {
                            out.append(c);
                            i++;
                        }
                        atom = -1;
                        repeated = false;
                    }
                    case ')' -> {
                        out.append(c);
                        i++;
                        atomAt(groups.isEmpty() ? -1 : groups.pop());
                    }
                    case '|' -> {
                        out.append(c);
                        i++;
                        atom = -1;
                        repeated = false;
                    }
                    case '*', '+', '?' -> {
                        if (repeated && c == '?' && lazyAllowed) {
                            out.append(c);
                            lazyAllowed = false;
                        } else {
                            repetition(String.valueOf(c));
                        }
                        i++;
                    }
                    case '{' -> {
                        int end = counted(i);
                        if (end < 0 || (atom < 0 && !repeated)) {
                            return null;
                        }
                        repetition(in.substring(i, end));
                        i = end;
                    }
                    default -> {
                        int start = out.length();
                        int cp = in.codePointAt(i);
                        out.appendCodePoint(cp);
                        i += Character.charCount(cp);
                        atomAt(start);
                    }
                }
            }
            out.append(")$");
            return out.toString();
        }

        private void atomAt(int start) {
            atom = start;
            repeated = false;
        }

        /**
         * A repetition. A second one in a row repeats the first one's whole
         * repetition, so the atom and its repetition are wrapped in a group.
         */
        private void repetition(String operator) {
            if (repeated && atom >= 0) {
                out.insert(atom, "(?:");
                out.append(')');
            }
            out.append(operator);
            repeated = true;
            lazyAllowed = true;
        }

        /** The end of a counted repetition starting at {@code at}; -1 when it is not one. */
        private int counted(int at) {
            int j = at + 1;
            int digits = j;
            while (j < in.length() && in.charAt(j) >= '0' && in.charAt(j) <= '9') {
                j++;
            }
            if (j == digits) {
                return -1;
            }
            if (j < in.length() && in.charAt(j) == ',') {
                j++;
                while (j < in.length() && in.charAt(j) >= '0' && in.charAt(j) <= '9') {
                    j++;
                }
            }
            if (j >= in.length() || in.charAt(j) != '}') {
                return -1;
            }
            return j + 1;
        }

        /** An escape at {@code i}. Inside a class it writes class members only. */
        private boolean escape(boolean inClass) {
            if (i + 1 >= in.length()) {
                return false;
            }
            char other = in.charAt(i + 1);
            i += 2;
            switch (other) {
                case 'i' -> set(inClass, NAME_START, NOT_NAME_START, false);
                case 'I' -> set(inClass, NAME_START, NOT_NAME_START, true);
                case 'c' -> set(inClass, NAME, NOT_NAME, false);
                case 'C' -> set(inClass, NAME, NOT_NAME, true);
                case 'd' -> set(inClass, DIGIT, NOT_DIGIT, false);
                case 'D' -> set(inClass, DIGIT, NOT_DIGIT, true);
                case 's' -> set(inClass, SPACE, NOT_SPACE, false);
                case 'S' -> set(inClass, SPACE, NOT_SPACE, true);
                case 'w' -> set(inClass, WORD, NOT_WORD, false);
                case 'W' -> set(inClass, WORD, NOT_WORD, true);
                case 'p', 'P', 'x' -> {
                    out.append('\\').append(other);
                    if (i < in.length() && in.charAt(i) == '{') {
                        int close = in.indexOf('}', i);
                        if (close < 0) {
                            return false;
                        }
                        out.append(in, i, close + 1);
                        i = close + 1;
                    } else {
                        // \pL is one letter; \x41 is two hex digits.
                        int take = other == 'x' ? 2 : 1;
                        int end = Math.min(in.length(), i + take);
                        out.append(in, i, end);
                        i = end;
                    }
                }
                default -> {
                    if (other >= '0' && other <= '9') {
                        // A backreference or an octal escape: the regex crate has neither.
                        return false;
                    }
                    out.append('\\').append(other);
                }
            }
            return true;
        }

        /** A class written whole outside a class, or its members inside one. */
        private void set(boolean inClass, String members, String complement, boolean negated) {
            String chosen = negated ? complement : members;
            if (inClass) {
                out.append(chosen);
            } else {
                out.append('[').append(chosen).append(']');
            }
        }

        /** A character class at {@code i}. */
        private boolean characterClass() {
            out.append('[');
            i++;
            if (i < in.length() && in.charAt(i) == '^') {
                out.append('^');
                i++;
            }
            boolean first = true;
            while (i < in.length()) {
                char c = in.charAt(i);
                if (c == ']' && !first) {
                    out.append(']');
                    i++;
                    return true;
                }
                first = false;
                if (c == '\\') {
                    if (!escape(true)) {
                        return false;
                    }
                    continue;
                }
                if (c == '[') {
                    int close = in.indexOf(":]", i);
                    if (in.startsWith("[:", i) && close > 0) {
                        out.append(in, i, close + 2);
                        i = close + 2;
                        continue;
                    }
                    // A nested class is a union in the regex crate and a literal in RE2/J.
                    return false;
                }
                if ((c == '&' || c == '-' || c == '~') && i + 1 < in.length() && in.charAt(i + 1) == c) {
                    // The regex crate's class set operators.
                    return false;
                }
                int cp = in.codePointAt(i);
                out.appendCodePoint(cp);
                i += Character.charCount(cp);
            }
            return false;
        }
    }

    /** An opening bracket, anything but a closing one, then {@code -[}. */
    private static boolean hasClassSubtraction(String pattern) {
        for (int start = 0; start < pattern.length(); start++) {
            if (pattern.charAt(start) != '[') {
                continue;
            }
            int end = pattern.indexOf(']', start + 1);
            if (end < 0) {
                end = pattern.length();
            }
            if (pattern.substring(start + 1, end).contains("-[")) {
                return true;
            }
        }
        return false;
    }

    private static boolean whiteSpace(int cp) {
        return (cp >= 0x09 && cp <= 0x0D) || cp == 0x20 || cp == 0x85 || cp == 0xA0 || cp == 0x1680
                || (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 || cp == 0x2029 || cp == 0x202F
                || cp == 0x205F || cp == 0x3000;
    }

    private static boolean word(int cp) {
        if (Character.isAlphabetic(cp) || cp == 0x200C || cp == 0x200D) {
            return true;
        }
        return switch (Character.getType(cp)) {
            case Character.NON_SPACING_MARK, Character.ENCLOSING_MARK, Character.COMBINING_SPACING_MARK,
                    Character.DECIMAL_DIGIT_NUMBER, Character.CONNECTOR_PUNCTUATION -> true;
            default -> false;
        };
    }

    private static boolean nameStart(int cp) {
        return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') || cp == '_' || cp == ':';
    }

    private static boolean nameChar(int cp) {
        return nameStart(cp) || (cp >= '0' && cp <= '9') || cp == '.' || cp == '-';
    }

    /**
     * The code points that pass {@code test}, as class members
     * (<code>\x{…}-\x{…}</code>). Surrogates are not scalar values and are left out.
     */
    private static String ranges(IntPredicate test) {
        StringBuilder members = new StringBuilder();
        int start = -1;
        for (int cp = 0; cp <= MAX_CODE_POINT + 1; cp++) {
            boolean in = cp <= MAX_CODE_POINT && !(cp >= 0xD800 && cp <= 0xDFFF) && test.test(cp);
            if (in && start < 0) {
                start = cp;
            } else if (!in && start >= 0) {
                members.append("\\x{").append(Integer.toHexString(start)).append('}');
                if (cp - 1 > start) {
                    members.append("-\\x{").append(Integer.toHexString(cp - 1)).append('}');
                }
                start = -1;
            }
        }
        return members.toString();
    }
}

package com.blog.gateway.common.constant;

import java.util.regex.Pattern;

/**
 * Illegal-character / dangerous-pattern detection used by {@code IllegalCharFilter}.
 *
 * <p>Blacklist covers: null bytes & control chars (excluding \t \r \n), SQL injection
 * signatures, and common XSS payloads. This is defense-in-depth; downstream services
 * must still escape on output.
 */
public final class CharBlacklist {

    /** Utility class; not instantiable. */
    private CharBlacklist() {}

    /** Control characters except tab(0x09), LF(0x0A), CR(0x0D). */
    public static final Pattern CONTROL_CHARS =
            Pattern.compile("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F]");

    /** SQL injection signatures (case-insensitive). */
    public static final Pattern[] SQL_INJECTION = {
            Pattern.compile("(?i)('|\\\")\\s*(or|and)\\s+('|\\\")?\\s*\\d+\\s*(=|<|>)\\s*\\d+"),
            Pattern.compile("(?i)\\bor\\b\\s+1\\s*=\\s*1"),
            Pattern.compile("(?i)union\\s+select"),
            Pattern.compile("(?i)\\bdrop\\s+table\\b"),
            Pattern.compile("(?i)\\binsert\\s+into\\b"),
            Pattern.compile("(?i)\\bdelete\\s+from\\b"),
            Pattern.compile("(?i)--\\s"),
            Pattern.compile("(?i)/\\*.*?\\*/"),
            Pattern.compile("(?i);\\s*(drop|update|delete|insert|alter)"),
            Pattern.compile("(?i)\\bexec(ute)?\\s*\\(")
    };

    /** XSS payloads (case-insensitive). */
    public static final Pattern[] XSS = {
            Pattern.compile("(?i)<\\s*script\\b"),
            Pattern.compile("(?i)</\\s*script\\s*>"),
            Pattern.compile("(?i)javascript:"),
            Pattern.compile("(?i)on(error|load|click|mouseover|focus|blur)\\s*="),
            Pattern.compile("(?i)<\\s*iframe\\b"),
            Pattern.compile("(?i)<\\s*img\\b[^>]*\\bon\\w+\\s*="),
            Pattern.compile("(?i)document\\.cookie"),
            Pattern.compile("(?i)eval\\s*\\(")
    };

    /**
     * Scan a string for dangerous content.
     *
     * @param input the value to check (may be {@code null})
     * @return the first matched reason (null byte / control char / SQLi / XSS),
     *         or {@code null} if the input is clean or {@code null}
     */
    public static String detect(String input) {
        if (input == null) {
            return null;
        }
        if (input.indexOf('\0') >= 0) {
            return "null byte";
        }
        if (CONTROL_CHARS.matcher(input).find()) {
            return "control character";
        }
        for (Pattern p : SQL_INJECTION) {
            if (p.matcher(input).find()) {
                return "sql injection pattern: " + p.pattern();
            }
        }
        for (Pattern p : XSS) {
            if (p.matcher(input).find()) {
                return "xss pattern: " + p.pattern();
            }
        }
        return null;
    }
}

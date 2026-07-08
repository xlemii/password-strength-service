package io.github.xlemii.passwordstrength.evaluation.model;

import java.util.Locale;

/**
 * Immutable input shared by all analyzers. Normalized (lower-case) views are
 * computed once here so individual analyzers do not repeat the work.
 */
public record PasswordContext(
        String password,
        String normalizedPassword,
        String normalizedUsername,
        String normalizedEmailLocalPart) {

    public static PasswordContext of(String password, String username, String email) {
        return new PasswordContext(
                password,
                lowerCase(password),
                lowerCase(username),
                lowerCase(emailLocalPart(email)));
    }

    private static String emailLocalPart(String email) {
        if (email == null) {
            return null;
        }
        int at = email.indexOf('@');
        return at > 0 ? email.substring(0, at) : email;
    }

    private static String lowerCase(String value) {
        return value == null ? null : value.toLowerCase(Locale.ROOT);
    }
}

package io.github.xlemii.passwordstrength.evaluation;

import org.springframework.stereotype.Component;

/**
 * Estimates password entropy in bits as {@code length * log2(poolSize)},
 * where the pool size is the union of the character classes actually used.
 *
 * <p>This is an upper-bound estimate: it assumes characters were drawn
 * uniformly from the pool, which humans never do. That is fine here, because
 * the estimate is only the <em>baseline</em> of the score - the pattern
 * analyzers (repeats, sequences, dictionary words, blocklist) subtract from
 * or cap it when the password is predictable in ways entropy cannot see.
 * Modelling attacker-aware entropy precisely (as zxcvbn does) was considered
 * and rejected as unnecessary complexity for this service.
 */
@Component
public class EntropyEstimator {

    private static final int LOWERCASE_POOL = 26;
    private static final int UPPERCASE_POOL = 26;
    private static final int DIGIT_POOL = 10;
    private static final int ASCII_SPECIAL_POOL = 33;
    /** Conservative bucket for anything beyond ASCII (accented letters, CJK, emoji). */
    private static final int NON_ASCII_POOL = 100;

    public double estimateBits(String password) {
        if (password == null || password.isEmpty()) {
            return 0;
        }
        boolean lower = false;
        boolean upper = false;
        boolean digit = false;
        boolean special = false;
        boolean nonAscii = false;

        int length = 0;
        for (int i = 0; i < password.length(); ) {
            int codePoint = password.codePointAt(i);
            if (codePoint > 127) {
                nonAscii = true;
            } else if (Character.isLowerCase(codePoint)) {
                lower = true;
            } else if (Character.isUpperCase(codePoint)) {
                upper = true;
            } else if (Character.isDigit(codePoint)) {
                digit = true;
            } else {
                special = true;
            }
            length++;
            i += Character.charCount(codePoint);
        }

        int pool = (lower ? LOWERCASE_POOL : 0)
                + (upper ? UPPERCASE_POOL : 0)
                + (digit ? DIGIT_POOL : 0)
                + (special ? ASCII_SPECIAL_POOL : 0)
                + (nonAscii ? NON_ASCII_POOL : 0);

        return length * (Math.log(pool) / Math.log(2));
    }
}

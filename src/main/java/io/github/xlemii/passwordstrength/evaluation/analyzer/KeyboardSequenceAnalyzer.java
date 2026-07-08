package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Detects fragments of physical keyboard rows ("qwerty", "asdf", "1qaz").
 * These look random to entropy estimators but are extremely predictable -
 * every cracking wordlist includes keyboard walks.
 *
 * <p>Rows are checked in both directions against the lower-cased password;
 * any window of {@value #MIN_FRAGMENT_LENGTH}+ consecutive row characters
 * counts as a hit.
 */
@Component
public class KeyboardSequenceAnalyzer implements PasswordAnalyzer {

    private static final int MIN_FRAGMENT_LENGTH = 4;
    private static final int PENALTY = 15;

    private static final List<String> KEYBOARD_ROWS = List.of(
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm",
            "1234567890",
            // common vertical walks
            "1qaz2wsx3edc4rfv5tgb6yhn7ujm",
            "zaq1xsw2cde3vfr4bgt5nhy6mju7");

    @Override
    public List<Finding> analyze(PasswordContext context) {
        String password = context.normalizedPassword();
        if (password.length() < MIN_FRAGMENT_LENGTH) {
            return List.of();
        }
        for (String row : KEYBOARD_ROWS) {
            String reversed = new StringBuilder(row).reverse().toString();
            for (int start = 0; start + MIN_FRAGMENT_LENGTH <= password.length(); start++) {
                String fragment = password.substring(start, start + MIN_FRAGMENT_LENGTH);
                if (row.contains(fragment) || reversed.contains(fragment)) {
                    return List.of(Finding.of(
                            IssueType.KEYBOARD_SEQUENCE,
                            "Password contains a keyboard pattern (e.g. \"" + fragment + "\").",
                            "Avoid keyboard walks like \"qwerty\" or \"1qaz\"; they are in every cracking wordlist.",
                            PENALTY));
                }
            }
        }
        return List.of();
    }
}

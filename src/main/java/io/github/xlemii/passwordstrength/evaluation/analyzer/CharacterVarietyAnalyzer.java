package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Reports which character classes are absent. Uses {@link Character} class
 * checks on code points, so non-ASCII letters (ą, ö, 漢) count as letters and
 * emojis count as special characters instead of being rejected.
 *
 * <p>Individual penalties are deliberately mild: per NIST SP 800-63B,
 * composition rules matter far less than length and not being a known
 * password. Variety mostly feeds the entropy estimate; these findings exist
 * to give the user concrete feedback.
 */
@Component
public class CharacterVarietyAnalyzer implements PasswordAnalyzer {

    private static final int MISSING_CLASS_PENALTY = 5;

    @Override
    public List<Finding> analyze(PasswordContext context) {
        boolean hasLower = false;
        boolean hasUpper = false;
        boolean hasDigit = false;
        boolean hasSpecial = false;

        for (int i = 0; i < context.password().length(); ) {
            int codePoint = context.password().codePointAt(i);
            if (Character.isLowerCase(codePoint)) {
                hasLower = true;
            } else if (Character.isUpperCase(codePoint)) {
                hasUpper = true;
            } else if (Character.isDigit(codePoint)) {
                hasDigit = true;
            } else {
                hasSpecial = true;
            }
            i += Character.charCount(codePoint);
        }

        List<Finding> findings = new ArrayList<>();
        if (!hasLower) {
            findings.add(missing(IssueType.NO_LOWERCASE, "lowercase letters"));
        }
        if (!hasUpper) {
            findings.add(missing(IssueType.NO_UPPERCASE, "uppercase letters"));
        }
        if (!hasDigit) {
            findings.add(missing(IssueType.NO_DIGIT, "digits"));
        }
        if (!hasSpecial) {
            findings.add(missing(IssueType.NO_SPECIAL_CHARACTER, "special characters"));
        }
        return findings;
    }

    private Finding missing(IssueType issue, String characterClass) {
        return Finding.of(
                issue,
                "Password contains no " + characterClass + ".",
                "Add " + characterClass + " to increase the search space for attackers.",
                MISSING_CLASS_PENALTY);
    }
}

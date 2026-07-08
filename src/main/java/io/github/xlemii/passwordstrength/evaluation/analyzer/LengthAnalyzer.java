package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Flags passwords shorter than the configured minimum. The penalty grows with
 * the shortfall, and very short passwords additionally cap the score - length
 * is the single strongest predictor of resistance to brute force, so no other
 * property should be able to compensate for a 5-character password.
 *
 * <p>The maximum length is enforced at the API validation layer, not here.
 */
@Component
public class LengthAnalyzer implements PasswordAnalyzer {

    private static final int PENALTY_PER_MISSING_CHARACTER = 8;
    private static final int SHORT_PASSWORD_SCORE_CAP = 30;

    private final int minLength;

    public LengthAnalyzer(PasswordPolicyProperties properties) {
        this.minLength = properties.minLength();
    }

    @Override
    public List<Finding> analyze(PasswordContext context) {
        int length = context.password().codePointCount(0, context.password().length());
        if (length >= minLength) {
            return List.of();
        }
        int shortfall = minLength - length;
        return List.of(Finding.capped(
                IssueType.TOO_SHORT,
                "Password is %d characters long; at least %d are required.".formatted(length, minLength),
                "Use at least %d characters - length protects better than complexity.".formatted(minLength),
                shortfall * PENALTY_PER_MISSING_CHARACTER,
                SHORT_PASSWORD_SCORE_CAP));
    }
}

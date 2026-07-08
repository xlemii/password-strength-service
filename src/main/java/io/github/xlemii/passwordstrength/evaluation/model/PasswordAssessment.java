package io.github.xlemii.passwordstrength.evaluation.model;

import java.util.List;

/**
 * Result of a full password evaluation, independent of the API representation.
 */
public record PasswordAssessment(
        int score,
        StrengthCategory strength,
        double entropyBits,
        List<Finding> findings) {
}

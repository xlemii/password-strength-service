package io.github.xlemii.passwordstrength.api.dto;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordAssessment;
import io.github.xlemii.passwordstrength.evaluation.model.StrengthCategory;

import java.util.List;

/**
 * API representation of an assessment. Deliberately contains only derived
 * data - the password itself is never echoed back.
 *
 * @param score           0 (unusable) to 100 (excellent)
 * @param strength        categorical bucket of the score
 * @param entropyBits     estimated entropy; exposed for observability and
 *                        client-side strength meters
 * @param issues          machine-readable codes for detected weaknesses
 * @param feedback        human-readable description of each weakness
 * @param recommendations deduplicated, actionable advice
 */
public record PasswordAssessmentResponse(
        int score,
        StrengthCategory strength,
        double entropyBits,
        List<String> issues,
        List<String> feedback,
        List<String> recommendations) {

    public static PasswordAssessmentResponse from(PasswordAssessment assessment) {
        List<Finding> findings = assessment.findings();
        return new PasswordAssessmentResponse(
                assessment.score(),
                assessment.strength(),
                assessment.entropyBits(),
                findings.stream().map(finding -> finding.issue().name()).toList(),
                findings.stream().map(Finding::message).toList(),
                findings.stream().map(Finding::recommendation).distinct().toList());
    }
}

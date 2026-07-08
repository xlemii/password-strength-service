package io.github.xlemii.passwordstrength.evaluation.model;

/**
 * A single weakness detected by an analyzer.
 *
 * @param issue          machine-readable issue code
 * @param message        human-readable description of what was found
 * @param recommendation actionable advice on how to fix it
 * @param penalty        points subtracted from the score (0-100 scale)
 * @param scoreCap       upper bound the final score cannot exceed while this
 *                       finding is present; {@link #NO_CAP} when the finding
 *                       does not cap the score
 */
public record Finding(
        IssueType issue,
        String message,
        String recommendation,
        int penalty,
        int scoreCap) {

    public static final int NO_CAP = 100;

    public static Finding of(IssueType issue, String message, String recommendation, int penalty) {
        return new Finding(issue, message, recommendation, penalty, NO_CAP);
    }

    /**
     * A finding severe enough that the overall score must not exceed
     * {@code scoreCap} no matter how high the entropy is - e.g. a password
     * that appears on a breached-password list is compromised regardless
     * of its theoretical complexity.
     */
    public static Finding capped(IssueType issue, String message, String recommendation, int penalty, int scoreCap) {
        return new Finding(issue, message, recommendation, penalty, scoreCap);
    }
}

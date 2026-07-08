package io.github.xlemii.passwordstrength.evaluation.model;

/**
 * Human-friendly strength buckets derived from the numeric score.
 */
public enum StrengthCategory {

    VERY_WEAK(0),
    WEAK(20),
    FAIR(40),
    STRONG(60),
    VERY_STRONG(80);

    private final int minScore;

    StrengthCategory(int minScore) {
        this.minScore = minScore;
    }

    public static StrengthCategory fromScore(int score) {
        StrengthCategory result = VERY_WEAK;
        for (StrengthCategory category : values()) {
            if (score >= category.minScore) {
                result = category;
            }
        }
        return result;
    }
}

package io.github.xlemii.passwordstrength.evaluation;

import io.github.xlemii.passwordstrength.evaluation.analyzer.PasswordAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordAssessment;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import io.github.xlemii.passwordstrength.evaluation.model.StrengthCategory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Orchestrates the full evaluation and turns it into a 0-100 score.
 *
 * <p>Scoring model:
 * <ol>
 *   <li><b>Baseline</b> - the entropy estimate mapped linearly onto 0-100,
 *       with {@value #FULL_SCORE_ENTROPY_BITS} bits scoring 100. 80 bits was
 *       chosen because it is far beyond online-attack feasibility and squarely
 *       in "resistant to offline attacks with a modern hash" territory.</li>
 *   <li><b>Penalties</b> - every finding subtracts its penalty. Penalties
 *       punish predictable structure that entropy overestimates.</li>
 *   <li><b>Caps</b> - fatal findings (breached password, contains username)
 *       clamp the final score to a low ceiling. A compromised password must
 *       never look "strong" just because it is long.</li>
 * </ol>
 *
 * <p>All analyzers always run and every finding is returned, so the caller
 * gets complete feedback in one round trip instead of fixing issues one at
 * a time.
 */
@Service
public class PasswordEvaluationService {

    private static final double FULL_SCORE_ENTROPY_BITS = 80.0;
    private static final double LOW_ENTROPY_THRESHOLD_BITS = 35.0;

    private final List<PasswordAnalyzer> analyzers;
    private final EntropyEstimator entropyEstimator;

    public PasswordEvaluationService(List<PasswordAnalyzer> analyzers, EntropyEstimator entropyEstimator) {
        this.analyzers = List.copyOf(analyzers);
        this.entropyEstimator = entropyEstimator;
    }

    public PasswordAssessment evaluate(String password, String username, String email) {
        PasswordContext context = PasswordContext.of(password, username, email);

        List<Finding> findings = new ArrayList<>();
        for (PasswordAnalyzer analyzer : analyzers) {
            findings.addAll(analyzer.analyze(context));
        }

        double entropyBits = entropyEstimator.estimateBits(password);
        if (entropyBits < LOW_ENTROPY_THRESHOLD_BITS) {
            findings.add(Finding.of(
                    IssueType.LOW_ENTROPY,
                    "Password entropy is low (%.0f bits).".formatted(entropyBits),
                    "Increase length and mix character types to raise entropy.",
                    0)); // entropy already determines the baseline; no double penalty
        }

        int score = score(entropyBits, findings);
        findings.sort(Comparator.comparingInt(Finding::penalty).reversed());

        return new PasswordAssessment(
                score,
                StrengthCategory.fromScore(score),
                round(entropyBits),
                List.copyOf(findings));
    }

    private int score(double entropyBits, List<Finding> findings) {
        double baseline = Math.min(100.0, entropyBits / FULL_SCORE_ENTROPY_BITS * 100.0);

        int totalPenalty = findings.stream().mapToInt(Finding::penalty).sum();
        int cap = findings.stream().mapToInt(Finding::scoreCap).min().orElse(Finding.NO_CAP);

        int score = (int) Math.round(baseline) - totalPenalty;
        return Math.max(0, Math.min(score, cap));
    }

    private double round(double value) {
        return Math.round(value * 10.0) / 10.0;
    }
}

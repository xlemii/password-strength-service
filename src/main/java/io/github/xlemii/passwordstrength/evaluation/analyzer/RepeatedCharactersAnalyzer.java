package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Detects runs of three or more identical characters ("aaa", "111!!!").
 * Repeated characters add length without adding unpredictability, so the
 * penalty scales with the number of redundant characters.
 */
@Component
public class RepeatedCharactersAnalyzer implements PasswordAnalyzer {

    private static final int MIN_RUN_LENGTH = 3;
    private static final int PENALTY_PER_REDUNDANT_CHARACTER = 4;
    private static final int MAX_PENALTY = 25;

    @Override
    public List<Finding> analyze(PasswordContext context) {
        String password = context.password();
        int redundantCharacters = 0;
        int longestRun = 1;
        int currentRun = 1;

        for (int i = 1; i < password.length(); i++) {
            if (password.charAt(i) == password.charAt(i - 1)) {
                currentRun++;
                if (currentRun > MIN_RUN_LENGTH - 1) {
                    redundantCharacters++;
                }
            } else {
                currentRun = 1;
            }
            longestRun = Math.max(longestRun, currentRun);
        }

        if (redundantCharacters == 0) {
            return List.of();
        }
        int penalty = Math.min(redundantCharacters * PENALTY_PER_REDUNDANT_CHARACTER, MAX_PENALTY);
        return List.of(Finding.of(
                IssueType.REPEATED_CHARACTERS,
                "Password contains runs of repeated characters (longest run: %d).".formatted(longestRun),
                "Avoid repeating the same character; repeats add length but no real strength.",
                penalty));
    }
}

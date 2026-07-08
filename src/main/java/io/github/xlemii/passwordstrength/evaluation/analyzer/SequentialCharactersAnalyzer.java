package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Detects ascending or descending runs of consecutive letters or digits of
 * length three or more ("abc", "987", "xyz"). Such sequences are among the
 * first candidates in dictionary-hybrid attacks.
 *
 * <p>Detection runs on the lower-cased password so "AbC" is still caught.
 */
@Component
public class SequentialCharactersAnalyzer implements PasswordAnalyzer {

    private static final int MIN_SEQUENCE_LENGTH = 3;
    private static final int PENALTY_PER_SEQUENCE_CHARACTER = 3;
    private static final int MAX_PENALTY = 20;

    @Override
    public List<Finding> analyze(PasswordContext context) {
        String password = context.normalizedPassword();
        int sequencedCharacters = 0;

        for (int direction : new int[] {1, -1}) {
            int run = 1;
            for (int i = 1; i < password.length(); i++) {
                char previous = password.charAt(i - 1);
                char current = password.charAt(i);
                boolean sameClass = (Character.isLetter(previous) && Character.isLetter(current))
                        || (Character.isDigit(previous) && Character.isDigit(current));
                if (sameClass && current - previous == direction) {
                    run++;
                    if (run >= MIN_SEQUENCE_LENGTH) {
                        sequencedCharacters++;
                    }
                } else {
                    run = 1;
                }
            }
        }

        if (sequencedCharacters == 0) {
            return List.of();
        }
        int penalty = Math.min(
                MIN_SEQUENCE_LENGTH + sequencedCharacters * PENALTY_PER_SEQUENCE_CHARACTER, MAX_PENALTY);
        return List.of(Finding.of(
                IssueType.SEQUENTIAL_CHARACTERS,
                "Password contains sequential characters such as \"abc\" or \"321\".",
                "Avoid alphabetical or numerical sequences; attackers try them early.",
                penalty));
    }
}

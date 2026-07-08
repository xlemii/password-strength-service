package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import io.github.xlemii.passwordstrength.evaluation.support.WordListReader;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

/**
 * Detects common English dictionary words embedded in the password.
 * Dictionary words reduce the effective search space drastically: attackers
 * mutate wordlists ("correcthorse" style bases) before trying random strings.
 *
 * <p>Only words of {@value #MIN_WORD_LENGTH}+ characters are flagged to avoid
 * false positives on incidental letter groups ("cat" inside "sZcAtq1!").
 * The penalty is moderate - a dictionary word is a weakness, not a
 * disqualifier, especially inside a long multi-word passphrase.
 */
@Component
public class DictionaryWordAnalyzer implements PasswordAnalyzer {

    private static final int MIN_WORD_LENGTH = 5;
    private static final int PENALTY = 10;

    private final Set<String> dictionaryWords;

    public DictionaryWordAnalyzer(PasswordPolicyProperties properties, WordListReader reader) {
        this.dictionaryWords = reader.read(properties.dictionaryWordsResource());
    }

    @Override
    public List<Finding> analyze(PasswordContext context) {
        String password = context.normalizedPassword();
        String longestMatch = "";
        for (int start = 0; start < password.length() - MIN_WORD_LENGTH + 1; start++) {
            for (int end = start + MIN_WORD_LENGTH; end <= password.length(); end++) {
                String candidate = password.substring(start, end);
                if (candidate.length() > longestMatch.length() && dictionaryWords.contains(candidate)) {
                    longestMatch = candidate;
                }
            }
        }
        if (longestMatch.isEmpty()) {
            return List.of();
        }
        return List.of(Finding.of(
                IssueType.DICTIONARY_WORD,
                "Password contains the dictionary word \"" + longestMatch + "\".",
                "Prefer several unrelated words or a generated password over a single dictionary word.",
                PENALTY));
    }
}

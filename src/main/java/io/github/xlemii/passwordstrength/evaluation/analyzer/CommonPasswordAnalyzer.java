package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import io.github.xlemii.passwordstrength.evaluation.support.WordListReader;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Checks the password against a blocklist of the 10,000 most common breached
 * passwords. Per NIST SP 800-63B this is the single most valuable check a
 * password service can perform: a password that appears on breach lists is
 * effectively already cracked, so a match caps the score near zero regardless
 * of any other property.
 *
 * <p>Common leetspeak substitutions are normalized before the lookup so that
 * trivially mangled variants ("P@ssw0rd") do not evade the blocklist.
 */
@Component
public class CommonPasswordAnalyzer implements PasswordAnalyzer {

    private static final int PENALTY = 100;
    private static final int SCORE_CAP = 5;

    private static final Map<Character, Character> LEET_SUBSTITUTIONS = Map.of(
            '@', 'a',
            '4', 'a',
            '3', 'e',
            '1', 'i',
            '!', 'i',
            '0', 'o',
            '$', 's',
            '5', 's',
            '7', 't');

    private final Set<String> commonPasswords;

    public CommonPasswordAnalyzer(PasswordPolicyProperties properties, WordListReader reader) {
        this.commonPasswords = reader.read(properties.commonPasswordsResource());
    }

    @Override
    public List<Finding> analyze(PasswordContext context) {
        String normalized = context.normalizedPassword();
        if (commonPasswords.contains(normalized) || commonPasswords.contains(unleet(normalized))) {
            return List.of(Finding.capped(
                    IssueType.COMMON_PASSWORD,
                    "Password matches a list of commonly used, breached passwords.",
                    "Choose a password that is not on public breach lists; consider a generated passphrase.",
                    PENALTY,
                    SCORE_CAP));
        }
        return List.of();
    }

    private String unleet(String value) {
        StringBuilder result = new StringBuilder(value.length());
        for (char c : value.toCharArray()) {
            result.append(LEET_SUBSTITUTIONS.getOrDefault(c, c));
        }
        return result.toString();
    }
}

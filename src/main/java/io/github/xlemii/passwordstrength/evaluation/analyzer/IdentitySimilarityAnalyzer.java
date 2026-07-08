package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import io.github.xlemii.passwordstrength.evaluation.support.Levenshtein;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Flags passwords derived from the user's own identifiers. Attackers always
 * try the username, the email local part and simple mutations of them first,
 * so these findings cap the score aggressively.
 *
 * <p>Two levels are distinguished:
 * <ul>
 *   <li><b>Containment</b> - the identifier (or a token of it, e.g. "kenobi"
 *       from "o.kenobi") appears inside the password.</li>
 *   <li><b>Similarity</b> - the whole password is a near-variant of the
 *       identifier (Levenshtein similarity &gt;= {@value #SIMILARITY_THRESHOLD}).</li>
 * </ul>
 */
@Component
public class IdentitySimilarityAnalyzer implements PasswordAnalyzer {

    private static final double SIMILARITY_THRESHOLD = 0.75;
    private static final int MIN_TOKEN_LENGTH = 4;
    private static final int CONTAINMENT_PENALTY = 40;
    private static final int CONTAINMENT_SCORE_CAP = 25;
    private static final int SIMILARITY_PENALTY = 30;
    private static final int SIMILARITY_SCORE_CAP = 30;

    @Override
    public List<Finding> analyze(PasswordContext context) {
        List<Finding> findings = new ArrayList<>();
        checkIdentifier(findings, context, context.normalizedUsername(),
                IssueType.CONTAINS_USERNAME, IssueType.SIMILAR_TO_USERNAME, "username");
        checkIdentifier(findings, context, context.normalizedEmailLocalPart(),
                IssueType.CONTAINS_EMAIL_LOCAL_PART, IssueType.SIMILAR_TO_EMAIL, "email address");
        return findings;
    }

    private void checkIdentifier(List<Finding> findings, PasswordContext context, String identifier,
                                 IssueType containsIssue, IssueType similarIssue, String label) {
        if (identifier == null || identifier.isBlank()) {
            return;
        }
        String password = context.normalizedPassword();

        if (containsToken(password, identifier)) {
            findings.add(Finding.capped(
                    containsIssue,
                    "Password contains your " + label + ".",
                    "Never base a password on your " + label + "; attackers try it first.",
                    CONTAINMENT_PENALTY,
                    CONTAINMENT_SCORE_CAP));
            return;
        }
        if (Levenshtein.similarity(password, identifier) >= SIMILARITY_THRESHOLD) {
            findings.add(Finding.capped(
                    similarIssue,
                    "Password is very similar to your " + label + ".",
                    "Choose a password unrelated to your " + label + ".",
                    SIMILARITY_PENALTY,
                    SIMILARITY_SCORE_CAP));
        }
    }

    /**
     * True when the identifier itself, or any of its alphanumeric tokens of
     * {@value #MIN_TOKEN_LENGTH}+ characters ("kenobi" in "o.kenobi"),
     * appears in the password.
     */
    private boolean containsToken(String password, String identifier) {
        if (identifier.length() >= MIN_TOKEN_LENGTH && password.contains(identifier)) {
            return true;
        }
        for (String token : identifier.split("[^\\p{L}\\p{N}]+")) {
            if (token.length() >= MIN_TOKEN_LENGTH && password.contains(token)) {
                return true;
            }
        }
        return false;
    }
}

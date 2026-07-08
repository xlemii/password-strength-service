package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;

import java.util.List;

/**
 * Strategy interface for a single, focused password check.
 *
 * <p>Implementations are discovered as Spring beans and executed by the
 * evaluation service. Adding a new check means adding a new implementation -
 * the scoring engine does not need to change (open/closed principle).
 */
public interface PasswordAnalyzer {

    /**
     * @return the weaknesses this analyzer detected; empty when the password
     *         passes the check
     */
    List<Finding> analyze(PasswordContext context);
}

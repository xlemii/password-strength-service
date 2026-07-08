package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class IdentitySimilarityAnalyzerTest {

    private final IdentitySimilarityAnalyzer analyzer = new IdentitySimilarityAnalyzer();

    @Test
    void flagsPasswordContainingUsername() {
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("okenobi123!", "okenobi", "o.kenobi@jedi-council.com"));

        assertThat(findings)
                .extracting(Finding::issue)
                .contains(IssueType.CONTAINS_USERNAME);
    }

    @Test
    void containmentCheckIsCaseInsensitive() {
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("xOkEnObIx99", "okenobi", "other@example.com"));

        assertThat(findings)
                .extracting(Finding::issue)
                .contains(IssueType.CONTAINS_USERNAME);
    }

    @Test
    void flagsPasswordContainingEmailLocalPartToken() {
        // "kenobi" is a token of the local part "o.kenobi"
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("kenobi!2024", "someuser", "o.kenobi@jedi-council.com"));

        assertThat(findings)
                .extracting(Finding::issue)
                .contains(IssueType.CONTAINS_EMAIL_LOCAL_PART);
    }

    @Test
    void flagsPasswordVerySimilarToUsername() {
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("okenob1", "okenobi", "other@example.com"));

        assertThat(findings)
                .extracting(Finding::issue)
                .contains(IssueType.SIMILAR_TO_USERNAME);
    }

    @Test
    void passesUnrelatedPassword() {
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("T7#kPv9!mQ2z", "okenobi", "o.kenobi@jedi-council.com"));

        assertThat(findings).isEmpty();
    }

    @Test
    void ignoresVeryShortIdentifierTokens() {
        // single-letter token "o" must not match every password containing "o"
        List<Finding> findings = analyzer.analyze(
                PasswordContext.of("Tomorrow#77", "xy", "o.k@example.com"));

        assertThat(findings).isEmpty();
    }
}

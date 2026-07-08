package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RepeatedCharactersAnalyzerTest {

    private final RepeatedCharactersAnalyzer analyzer = new RepeatedCharactersAnalyzer();

    @Test
    void ignoresDoubleCharacters() {
        assertThat(analyzer.analyze(context("aabbcc"))).isEmpty();
    }

    @Test
    void flagsTripleCharacterRun() {
        List<Finding> findings = analyzer.analyze(context("aaa"));

        assertThat(findings)
                .extracting(Finding::issue)
                .containsExactly(IssueType.REPEATED_CHARACTERS);
    }

    @Test
    void penaltyGrowsWithRunLengthButIsCapped() {
        int shortRunPenalty = analyzer.analyze(context("xaaax")).getFirst().penalty();
        int longRunPenalty = analyzer.analyze(context("xaaaaaaax")).getFirst().penalty();
        int extremePenalty = analyzer.analyze(context("a".repeat(50))).getFirst().penalty();

        assertThat(longRunPenalty).isGreaterThan(shortRunPenalty);
        assertThat(extremePenalty).isEqualTo(25);
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

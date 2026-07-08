package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class LengthAnalyzerTest {

    private final LengthAnalyzer analyzer =
            new LengthAnalyzer(new PasswordPolicyProperties(8, 128, null, null));

    @Test
    void flagsPasswordShorterThanMinimum() {
        List<Finding> findings = analyzer.analyze(context("abc"));

        assertThat(findings).hasSize(1);
        Finding finding = findings.getFirst();
        assertThat(finding.issue()).isEqualTo(IssueType.TOO_SHORT);
        assertThat(finding.penalty()).isEqualTo(5 * 8);
        assertThat(finding.scoreCap()).isLessThan(Finding.NO_CAP);
    }

    @Test
    void acceptsPasswordAtExactMinimum() {
        assertThat(analyzer.analyze(context("12345678"))).isEmpty();
    }

    @Test
    void countsCodePointsNotUtf16Units() {
        // 8 emojis = 16 UTF-16 code units but 8 real characters
        assertThat(analyzer.analyze(context("😀😀😀😀😀😀😀😀"))).isEmpty();
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

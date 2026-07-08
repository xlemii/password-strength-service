package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import io.github.xlemii.passwordstrength.evaluation.support.WordListReader;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CommonPasswordAnalyzerTest {

    private final CommonPasswordAnalyzer analyzer = new CommonPasswordAnalyzer(
            properties("password\nletmein\ndragon"), new WordListReader());

    @Test
    void flagsExactMatch() {
        List<Finding> findings = analyzer.analyze(context("letmein"));

        assertThat(findings).hasSize(1);
        assertThat(findings.getFirst().issue()).isEqualTo(IssueType.COMMON_PASSWORD);
        assertThat(findings.getFirst().scoreCap()).isLessThanOrEqualTo(5);
    }

    @Test
    void matchIsCaseInsensitive() {
        assertThat(analyzer.analyze(context("PaSsWoRd"))).isNotEmpty();
    }

    @Test
    void flagsLeetspeakVariant() {
        assertThat(analyzer.analyze(context("P@ssw0rd"))).isNotEmpty();
        assertThat(analyzer.analyze(context("dr4g0n"))).isNotEmpty();
    }

    @Test
    void passesUncommonPassword() {
        assertThat(analyzer.analyze(context("T7#kPv9!mQ2z"))).isEmpty();
    }

    private static PasswordPolicyProperties properties(String passwords) {
        return new PasswordPolicyProperties(
                8, 128, new ByteArrayResource(passwords.getBytes(StandardCharsets.UTF_8)), null);
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

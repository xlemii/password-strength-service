package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class KeyboardSequenceAnalyzerTest {

    private final KeyboardSequenceAnalyzer analyzer = new KeyboardSequenceAnalyzer();

    @ParameterizedTest
    @ValueSource(strings = {"qwerty2024", "myASDFgh!", "poiuy55", "x1qaz2wsxX", "zxcvbnm"})
    void flagsKeyboardWalks(String password) {
        assertThat(analyzer.analyze(context(password)))
                .extracting(Finding::issue)
                .containsExactly(IssueType.KEYBOARD_SEQUENCE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"correct horse", "T7#kPv9!m", "qwe", "aqswde"})
    void ignoresNonKeyboardPatterns(String password) {
        assertThat(analyzer.analyze(context(password))).isEmpty();
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

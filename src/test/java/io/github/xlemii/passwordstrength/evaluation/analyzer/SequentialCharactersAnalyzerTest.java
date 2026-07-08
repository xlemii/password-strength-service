package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SequentialCharactersAnalyzerTest {

    private final SequentialCharactersAnalyzer analyzer = new SequentialCharactersAnalyzer();

    @ParameterizedTest
    @ValueSource(strings = {"abcdef", "xyz", "123456", "987", "xAbCx"})
    void flagsAscendingAndDescendingSequences(String password) {
        assertThat(analyzer.analyze(context(password)))
                .extracting(Finding::issue)
                .containsExactly(IssueType.SEQUENTIAL_CHARACTERS);
    }

    @ParameterizedTest
    @ValueSource(strings = {"acegik", "a1b2c3", "hello", "8642"})
    void ignoresNonConsecutiveCharacters(String password) {
        assertThat(analyzer.analyze(context(password))).isEmpty();
    }

    @Test
    void doesNotBridgeLetterAndDigitClasses() {
        // '9' -> ':' -> ';' would be consecutive in raw char codes; digits and
        // letters must not chain across class boundaries
        assertThat(analyzer.analyze(context("hi89:;ab"))).isEmpty();
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

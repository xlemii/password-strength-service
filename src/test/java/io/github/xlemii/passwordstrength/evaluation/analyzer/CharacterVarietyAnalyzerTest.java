package io.github.xlemii.passwordstrength.evaluation.analyzer;

import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordContext;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CharacterVarietyAnalyzerTest {

    private final CharacterVarietyAnalyzer analyzer = new CharacterVarietyAnalyzer();

    @Test
    void passesWhenAllCharacterClassesPresent() {
        assertThat(analyzer.analyze(context("aB3!xyz"))).isEmpty();
    }

    @Test
    void reportsEveryMissingClass() {
        List<Finding> findings = analyzer.analyze(context("abcdef"));

        assertThat(findings)
                .extracting(Finding::issue)
                .containsExactlyInAnyOrder(
                        IssueType.NO_UPPERCASE,
                        IssueType.NO_DIGIT,
                        IssueType.NO_SPECIAL_CHARACTER);
    }

    @Test
    void recognizesNonAsciiLetters() {
        List<Finding> findings = analyzer.analyze(context("żółćŻÓŁĆ1!"));

        assertThat(findings).isEmpty();
    }

    @Test
    void countsEmojiAsSpecialCharacter() {
        List<Finding> findings = analyzer.analyze(context("aB1😀"));

        assertThat(findings).isEmpty();
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

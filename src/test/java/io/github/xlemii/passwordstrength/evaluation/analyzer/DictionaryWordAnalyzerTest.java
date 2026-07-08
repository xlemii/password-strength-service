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

class DictionaryWordAnalyzerTest {

    private final DictionaryWordAnalyzer analyzer = new DictionaryWordAnalyzer(
            properties("summer\nwinter\nhouse\ncats"), new WordListReader());

    @Test
    void flagsEmbeddedDictionaryWord() {
        List<Finding> findings = analyzer.analyze(context("xXsummer99!"));

        assertThat(findings).hasSize(1);
        assertThat(findings.getFirst().issue()).isEqualTo(IssueType.DICTIONARY_WORD);
        assertThat(findings.getFirst().message()).contains("summer");
    }

    @Test
    void detectionIsCaseInsensitive() {
        assertThat(analyzer.analyze(context("WiNtEr2024"))).isNotEmpty();
    }

    @Test
    void ignoresWordsShorterThanFiveCharacters() {
        // "cats" is in the list but below the minimum flagged length
        assertThat(analyzer.analyze(context("cats-Xq7!"))).isEmpty();
    }

    @Test
    void passesPasswordWithoutDictionaryWords() {
        assertThat(analyzer.analyze(context("T7#kPv9!mQ2z"))).isEmpty();
    }

    private static PasswordPolicyProperties properties(String words) {
        return new PasswordPolicyProperties(
                8, 128, null, new ByteArrayResource(words.getBytes(StandardCharsets.UTF_8)));
    }

    private PasswordContext context(String password) {
        return PasswordContext.of(password, "user", "user@example.com");
    }
}

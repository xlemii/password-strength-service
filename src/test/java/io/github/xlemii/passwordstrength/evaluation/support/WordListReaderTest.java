package io.github.xlemii.passwordstrength.evaluation.support;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class WordListReaderTest {

    private final WordListReader reader = new WordListReader();

    @Test
    void skipsCommentsAndBlankLinesAndLowerCases() {
        Set<String> words = reader.read(resource("""
                # header comment
                Alpha

                beta
                  gamma\s
                """));

        assertThat(words).containsExactlyInAnyOrder("alpha", "beta", "gamma");
    }

    private static ByteArrayResource resource(String content) {
        return new ByteArrayResource(content.getBytes(StandardCharsets.UTF_8));
    }
}

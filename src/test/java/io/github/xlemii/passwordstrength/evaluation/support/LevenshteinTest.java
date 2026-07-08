package io.github.xlemii.passwordstrength.evaluation.support;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

class LevenshteinTest {

    @Test
    void distanceOfEqualStringsIsZero() {
        assertThat(Levenshtein.distance("kitten", "kitten")).isZero();
    }

    @Test
    void computesClassicExample() {
        assertThat(Levenshtein.distance("kitten", "sitting")).isEqualTo(3);
    }

    @Test
    void handlesEmptyStrings() {
        assertThat(Levenshtein.distance("", "abc")).isEqualTo(3);
        assertThat(Levenshtein.similarity("", "")).isEqualTo(1.0);
    }

    @Test
    void similarityIsSymmetricAndBounded() {
        double similarity = Levenshtein.similarity("okenobi", "okenob1");

        assertThat(similarity)
                .isEqualTo(Levenshtein.similarity("okenob1", "okenobi"))
                .isCloseTo(6.0 / 7.0, within(1e-9));
    }
}

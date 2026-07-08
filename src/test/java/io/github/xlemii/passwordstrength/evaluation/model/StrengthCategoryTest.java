package io.github.xlemii.passwordstrength.evaluation.model;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class StrengthCategoryTest {

    @ParameterizedTest
    @CsvSource({
            "0, VERY_WEAK",
            "19, VERY_WEAK",
            "20, WEAK",
            "39, WEAK",
            "40, FAIR",
            "59, FAIR",
            "60, STRONG",
            "79, STRONG",
            "80, VERY_STRONG",
            "100, VERY_STRONG"})
    void mapsScoreToCategory(int score, StrengthCategory expected) {
        assertThat(StrengthCategory.fromScore(score)).isEqualTo(expected);
    }
}

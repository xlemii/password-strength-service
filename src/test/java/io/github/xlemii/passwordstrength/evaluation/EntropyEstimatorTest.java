package io.github.xlemii.passwordstrength.evaluation;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

class EntropyEstimatorTest {

    private final EntropyEstimator estimator = new EntropyEstimator();

    @Test
    void emptyAndNullPasswordsHaveZeroEntropy() {
        assertThat(estimator.estimateBits(null)).isZero();
        assertThat(estimator.estimateBits("")).isZero();
    }

    @Test
    void lowercaseOnlyUsesPoolOf26() {
        // 8 * log2(26) = 37.6
        assertThat(estimator.estimateBits("abcdefgh")).isCloseTo(37.6, within(0.1));
    }

    @Test
    void mixedCharacterClassesGrowThePool() {
        double lowercaseOnly = estimator.estimateBits("abcdefgh");
        double withUppercase = estimator.estimateBits("abcdefgH");
        double withEverything = estimator.estimateBits("abcdeF1!");

        assertThat(withUppercase).isGreaterThan(lowercaseOnly);
        assertThat(withEverything).isGreaterThan(withUppercase);
    }

    @Test
    void entropyScalesWithLength() {
        assertThat(estimator.estimateBits("abcdefghabcdefgh"))
                .isEqualTo(estimator.estimateBits("abcdefgh") * 2);
    }

    @Test
    void nonAsciiCharactersUseConservativeExtraPool() {
        // emoji is a single character drawn from the non-ASCII bucket
        double asciiOnly = estimator.estimateBits("abcdefgh");
        double withEmoji = estimator.estimateBits("abcdefg😀");

        assertThat(withEmoji).isGreaterThan(asciiOnly);
    }
}

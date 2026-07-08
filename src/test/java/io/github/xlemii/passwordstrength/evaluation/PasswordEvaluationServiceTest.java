package io.github.xlemii.passwordstrength.evaluation;

import io.github.xlemii.passwordstrength.config.PasswordPolicyProperties;
import io.github.xlemii.passwordstrength.evaluation.analyzer.CharacterVarietyAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.CommonPasswordAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.DictionaryWordAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.IdentitySimilarityAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.KeyboardSequenceAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.LengthAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.RepeatedCharactersAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.analyzer.SequentialCharactersAnalyzer;
import io.github.xlemii.passwordstrength.evaluation.model.Finding;
import io.github.xlemii.passwordstrength.evaluation.model.IssueType;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordAssessment;
import io.github.xlemii.passwordstrength.evaluation.model.StrengthCategory;
import io.github.xlemii.passwordstrength.evaluation.support.WordListReader;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Wires the real analyzers (with a small in-memory blocklist) to verify the
 * combined scoring behaviour end to end.
 */
class PasswordEvaluationServiceTest {

    private final PasswordEvaluationService service = buildService();

    @Test
    void strongRandomPasswordScoresHighWithNoIssues() {
        PasswordAssessment assessment = service.evaluate("T7#kPv9!mQ2zWx4c", "okenobi", "o.kenobi@jedi-council.com");

        assertThat(assessment.score()).isGreaterThanOrEqualTo(80);
        assertThat(assessment.strength()).isEqualTo(StrengthCategory.VERY_STRONG);
        assertThat(assessment.findings()).isEmpty();
    }

    @Test
    void breachedPasswordIsCappedNearZeroDespiteLength() {
        PasswordAssessment assessment = service.evaluate("sunshine", "okenobi", "o.kenobi@jedi-council.com");

        assertThat(assessment.score()).isLessThanOrEqualTo(5);
        assertThat(assessment.strength()).isEqualTo(StrengthCategory.VERY_WEAK);
        assertThat(issues(assessment)).contains(IssueType.COMMON_PASSWORD);
    }

    @Test
    void passwordContainingUsernameIsCapped() {
        PasswordAssessment assessment = service.evaluate(
                "okenobi-Xy9!Qw3#", "okenobi", "o.kenobi@jedi-council.com");

        assertThat(assessment.score()).isLessThanOrEqualTo(25);
        assertThat(issues(assessment)).contains(IssueType.CONTAINS_USERNAME);
    }

    @Test
    void shortPasswordReportsLowEntropyAndTooShort() {
        PasswordAssessment assessment = service.evaluate("aB1!", "okenobi", "o.kenobi@jedi-council.com");

        assertThat(issues(assessment)).contains(IssueType.TOO_SHORT, IssueType.LOW_ENTROPY);
        assertThat(assessment.strength()).isEqualTo(StrengthCategory.VERY_WEAK);
    }

    @Test
    void scoreNeverLeavesValidRange() {
        List<String> extremes = List.of(
                "a",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "123456",
                "T7#kPv9!mQ2zWx4cT7#kPv9!mQ2zWx4c",
                "😀😀😀😀😀😀😀😀😀😀😀😀");

        for (String password : extremes) {
            PasswordAssessment assessment = service.evaluate(password, "user", "user@example.com");
            assertThat(assessment.score()).isBetween(0, 100);
        }
    }

    @Test
    void findingsAreSortedByPenaltyDescending() {
        PasswordAssessment assessment = service.evaluate("abc", "user", "user@example.com");

        List<Integer> penalties = assessment.findings().stream().map(Finding::penalty).toList();
        assertThat(penalties).isSortedAccordingTo((a, b) -> b - a);
    }

    private static List<IssueType> issues(PasswordAssessment assessment) {
        return assessment.findings().stream().map(Finding::issue).toList();
    }

    private static PasswordEvaluationService buildService() {
        PasswordPolicyProperties properties = new PasswordPolicyProperties(
                8, 128,
                new ByteArrayResource("123456\npassword\nsunshine".getBytes(StandardCharsets.UTF_8)),
                new ByteArrayResource("summer\nwinter".getBytes(StandardCharsets.UTF_8)));
        WordListReader reader = new WordListReader();

        return new PasswordEvaluationService(
                List.of(
                        new LengthAnalyzer(properties),
                        new CharacterVarietyAnalyzer(),
                        new RepeatedCharactersAnalyzer(),
                        new SequentialCharactersAnalyzer(),
                        new KeyboardSequenceAnalyzer(),
                        new CommonPasswordAnalyzer(properties, reader),
                        new DictionaryWordAnalyzer(properties, reader),
                        new IdentitySimilarityAnalyzer()),
                new EntropyEstimator());
    }
}

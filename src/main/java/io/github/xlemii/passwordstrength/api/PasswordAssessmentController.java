package io.github.xlemii.passwordstrength.api;

import io.github.xlemii.passwordstrength.api.dto.PasswordAssessmentRequest;
import io.github.xlemii.passwordstrength.api.dto.PasswordAssessmentResponse;
import io.github.xlemii.passwordstrength.evaluation.PasswordEvaluationService;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordAssessment;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * POST /api/v1/password-assessments
 *
 * <p>Modeled as creating an assessment resource. The assessment is computed
 * and returned but never persisted, so the endpoint responds 200 rather than
 * 201-with-Location. POST (not GET) is required regardless: the payload
 * contains a credential, which must never appear in URLs, access logs or
 * browser history.
 */
@RestController
@RequestMapping(path = "/api/v1/password-assessments")
public class PasswordAssessmentController {

    private final PasswordEvaluationService evaluationService;

    public PasswordAssessmentController(PasswordEvaluationService evaluationService) {
        this.evaluationService = evaluationService;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public PasswordAssessmentResponse assess(@Valid @RequestBody PasswordAssessmentRequest request) {
        PasswordAssessment assessment = evaluationService.evaluate(
                request.password(), request.username(), request.email());
        return PasswordAssessmentResponse.from(assessment);
    }
}

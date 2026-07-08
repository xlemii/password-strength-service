package io.github.xlemii.passwordstrength.api;

import io.github.xlemii.passwordstrength.config.JacksonConfig;
import io.github.xlemii.passwordstrength.evaluation.PasswordEvaluationService;
import io.github.xlemii.passwordstrength.evaluation.model.PasswordAssessment;
import io.github.xlemii.passwordstrength.evaluation.model.StrengthCategory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Web-slice tests: request mapping, validation and error translation.
 * The evaluation service is mocked; its logic has its own unit tests.
 */
@WebMvcTest(PasswordAssessmentController.class)
@Import(JacksonConfig.class)
class PasswordAssessmentControllerTest {

    private static final String ENDPOINT = "/api/v1/password-assessments";
    private static final String VALID_BODY = """
            {
              "username": "okenobi",
              "email": "o.kenobi@jedi-council.com",
              "password": "Hello there!"
            }
            """;

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private PasswordEvaluationService evaluationService;

    @Test
    void returnsAssessmentForValidRequest() throws Exception {
        when(evaluationService.evaluate(anyString(), anyString(), anyString()))
                .thenReturn(new PasswordAssessment(81, StrengthCategory.VERY_STRONG, 76.9, List.of()));

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(VALID_BODY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.score").value(81))
                .andExpect(jsonPath("$.strength").value("VERY_STRONG"))
                .andExpect(jsonPath("$.entropyBits").value(76.9))
                .andExpect(jsonPath("$.issues").isArray())
                .andExpect(jsonPath("$.feedback").isArray())
                .andExpect(jsonPath("$.recommendations").isArray());
    }

    @Test
    void rejectsMissingFields() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Validation failed"))
                .andExpect(jsonPath("$.errors.length()").value(3));
    }

    @Test
    void rejectsBlankAndWhitespaceOnlyValues() throws Exception {
        String body = """
                {"username": "   ", "email": "", "password": "\\t "}
                """;

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[?(@.field == 'username')]").exists())
                .andExpect(jsonPath("$.errors[?(@.field == 'email')]").exists())
                .andExpect(jsonPath("$.errors[?(@.field == 'password')]").exists());
    }

    @Test
    void rejectsInvalidEmail() throws Exception {
        String body = """
                {"username": "okenobi", "email": "not-an-email", "password": "Hello there!"}
                """;

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].field").value("email"));
    }

    @Test
    void rejectsExtremelyLongPassword() throws Exception {
        String body = """
                {"username": "okenobi", "email": "o.kenobi@jedi-council.com", "password": "%s"}
                """.formatted("x".repeat(5000));

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].field").value("password"));
    }

    @Test
    void validationErrorsNeverEchoSubmittedValues() throws Exception {
        String body = """
                {"username": "okenobi", "email": "not-an-email", "password": "SuperSecret-Value-123"}
                """;

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(org.hamcrest.Matchers.not(
                        org.hamcrest.Matchers.containsString("SuperSecret-Value-123"))));
    }

    @Test
    void rejectsMalformedJson() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("{\"username\": "))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Malformed request body"));
    }

    @Test
    void rejectsDuplicatedJsonProperties() throws Exception {
        String body = """
                {"username": "okenobi", "email": "o.kenobi@jedi-council.com",
                 "password": "first", "password": "second"}
                """;

        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Malformed request body"));
    }

    @Test
    void rejectsNonJsonContentType() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.TEXT_PLAIN).content(VALID_BODY))
                .andExpect(status().isUnsupportedMediaType());
    }

    @Test
    void rejectsUnsupportedHttpMethod() throws Exception {
        mockMvc.perform(get(ENDPOINT))
                .andExpect(status().isMethodNotAllowed());
    }
}

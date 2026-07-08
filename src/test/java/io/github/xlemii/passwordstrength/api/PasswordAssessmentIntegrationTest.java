package io.github.xlemii.passwordstrength.api;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Full-stack tests against the real application context, real word lists
 * included - these pin the end-to-end behaviour for representative inputs.
 */
@SpringBootTest
@AutoConfigureMockMvc
class PasswordAssessmentIntegrationTest {

    private static final String ENDPOINT = "/api/v1/password-assessments";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void assessesReasonablePassphraseAsStrong() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": "okenobi", "email": "o.kenobi@jedi-council.com", "password": "Hello there!"}
                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.score").value(greaterThanOrEqualTo(60)))
                .andExpect(jsonPath("$.issues").value(hasItem("NO_DIGIT")));
    }

    @Test
    void flagsBreachedPasswordAsVeryWeak() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": "okenobi", "email": "o.kenobi@jedi-council.com", "password": "P@ssw0rd"}
                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.score").value(lessThanOrEqualTo(5)))
                .andExpect(jsonPath("$.strength").value("VERY_WEAK"))
                .andExpect(jsonPath("$.issues").value(hasItem("COMMON_PASSWORD")));
    }

    @Test
    void flagsPasswordDerivedFromEmail() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": "someuser", "email": "o.kenobi@jedi-council.com", "password": "kenobi!Rules99"}
                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issues").value(hasItem("CONTAINS_EMAIL_LOCAL_PART")))
                .andExpect(jsonPath("$.score").value(lessThanOrEqualTo(25)));
    }

    @Test
    void handlesUnicodeAndEmojiPasswords() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": "okenobi", "email": "o.kenobi@jedi-council.com", "password": "zażółćGęśląJaźń😀7!"}
                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.score").value(greaterThanOrEqualTo(80)))
                .andExpect(jsonPath("$.strength").value("VERY_STRONG"));
    }

    @Test
    void acceptsPasswordAtExactMaximumLength() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": "okenobi", "email": "o.kenobi@jedi-council.com", "password": "%s"}
                        """.formatted("aB1!".repeat(32))))
                .andExpect(status().isOk());
    }

    @Test
    void rejectsNullValues() throws Exception {
        mockMvc.perform(post(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("""
                        {"username": null, "email": null, "password": null}
                        """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.length()").value(3));
    }

    @Test
    void unknownPathReturnsProblemDetail() throws Exception {
        mockMvc.perform(post("/api/v1/nonexistent").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.title").value("Resource not found"));
    }
}

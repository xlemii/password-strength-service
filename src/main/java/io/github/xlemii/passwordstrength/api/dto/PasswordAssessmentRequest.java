package io.github.xlemii.passwordstrength.api.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Assessment request. Username and email are required because the evaluation
 * checks the password against them - assessing a password without them would
 * silently skip those checks and overstate strength.
 *
 * <p>Note the password is <em>not</em> required to satisfy the policy here:
 * a 3-character password is a perfectly valid thing to <em>assess</em> (it
 * scores near zero). Validation only rejects inputs that are unusable or
 * abusive: blank values and oversized payloads. The 128-character password
 * limit guards CPU-bound analysis against megabyte inputs while exceeding
 * any realistic password manager setting.
 */
public record PasswordAssessmentRequest(

        @NotBlank(message = "username is required")
        @Size(max = 64, message = "username must not exceed {max} characters")
        String username,

        @NotBlank(message = "email is required")
        @Email(message = "email must be a well-formed email address")
        @Size(max = 254, message = "email must not exceed {max} characters")
        String email,

        @NotBlank(message = "password is required")
        @Size(max = 128, message = "password must not exceed {max} characters")
        String password) {
}

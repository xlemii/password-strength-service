package io.github.xlemii.passwordstrength.evaluation.model;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordContextTest {

    @Test
    void extractsAndLowerCasesEmailLocalPart() {
        PasswordContext context = PasswordContext.of("Secret1!", "User", "O.Kenobi@Jedi-Council.com");

        assertThat(context.normalizedEmailLocalPart()).isEqualTo("o.kenobi");
        assertThat(context.normalizedUsername()).isEqualTo("user");
        assertThat(context.normalizedPassword()).isEqualTo("secret1!");
    }

    @Test
    void keepsWholeValueWhenEmailHasNoAtSign() {
        PasswordContext context = PasswordContext.of("Secret1!", "user", "not-an-email");

        assertThat(context.normalizedEmailLocalPart()).isEqualTo("not-an-email");
    }

    @Test
    void toleratesNullIdentifiers() {
        PasswordContext context = PasswordContext.of("Secret1!", null, null);

        assertThat(context.normalizedUsername()).isNull();
        assertThat(context.normalizedEmailLocalPart()).isNull();
    }
}

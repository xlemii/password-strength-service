package io.github.xlemii.passwordstrength.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.core.io.Resource;

/**
 * Externalized password policy so limits and data sets can be tuned per
 * environment without a code change.
 */
@ConfigurationProperties("password-policy")
public record PasswordPolicyProperties(
        @DefaultValue("8") int minLength,
        @DefaultValue("128") int maxLength,
        Resource commonPasswordsResource,
        Resource dictionaryWordsResource) {
}

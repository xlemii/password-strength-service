package io.github.xlemii.passwordstrength.config;

import com.fasterxml.jackson.core.JsonParser;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Hardens JSON parsing. By default Jackson silently keeps the last value of
 * a duplicated property, which lets a request like
 * {@code {"password":"weak","password":"Str0ng!"}} present different values
 * to different parsers - a classic smuggling vector in security-sensitive
 * APIs. Duplicates are rejected outright (mapped to 400 by the global
 * exception handler).
 */
@Configuration
public class JacksonConfig {

    @Bean
    Jackson2ObjectMapperBuilderCustomizer strictJsonParsing() {
        return builder -> builder.featuresToEnable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
    }
}

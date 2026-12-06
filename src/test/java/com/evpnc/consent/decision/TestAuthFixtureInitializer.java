package com.evpnc.consent.decision;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * Injects deterministic test-only PBKDF2 fixture credentials without committing hashes in properties files.
 */
@Configuration
public class TestAuthFixtureInitializer {

    @Bean
    public static org.springframework.beans.factory.config.BeanFactoryPostProcessor testOperatorHashPostProcessor(
            ConfigurableEnvironment environment) {
        return beanFactory -> {
            String hash = LocalOidcIssuerService.hashPasswordPbkdf2("local-dev-operator-pass");
            environment.getPropertySources().addFirst(
                    new MapPropertySource("testAuthFixture",
                            java.util.Map.of("evpnc.auth.operator.password-hash", hash)));
        };
    }
}

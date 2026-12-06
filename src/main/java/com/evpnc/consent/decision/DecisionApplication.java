package com.evpnc.consent.decision;

import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import java.util.Arrays;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Spring Boot entry point for the fail-closed EV PnC Roaming Consent PDP.
 */
@SpringBootApplication
public class DecisionApplication {

    public static void main(String[] args) {
        boolean migrateOnly = Arrays.stream(args).anyMatch("--app.migrate-only=true"::equals);
        SpringApplication app = new SpringApplication(DecisionApplication.class);
        if (migrateOnly) {
            app.setWebApplicationType(WebApplicationType.NONE);
            try (ConfigurableApplicationContext ctx = app.run(args)) {
                ctx.getBean(PostgresRedisConsentStore.class).migrateSchema();
            }
            return;
        }
        app.run(args);
    }
}

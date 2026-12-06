package com.evpnc.consent.decision.web;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * Serves the minimal EV PnC Consent Operator Console with relative same-origin redirects.
 */
@Controller
public class OperatorConsoleController {

    private final String operatorHtml;

    public OperatorConsoleController() {
        this.operatorHtml = loadOperatorHtml();
    }

    @GetMapping("/")
    public ResponseEntity<Void> rootRedirect() {
        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create("/operator/"))
                .build();
    }

    @GetMapping("/operator")
    public ResponseEntity<Void> operatorSlashRedirect() {
        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create("/operator/"))
                .build();
    }

    @GetMapping(value = "/operator/", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    public ResponseEntity<String> operatorIndex() {
        return ResponseEntity.ok()
                .contentType(MediaType.TEXT_HTML)
                .body(operatorHtml);
    }

    private static String loadOperatorHtml() {
        ClassPathResource resource = new ClassPathResource("static/operator/index.html");
        try (InputStream in = resource.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new IllegalStateException("Missing static/operator/index.html resource", ex);
        }
    }
}

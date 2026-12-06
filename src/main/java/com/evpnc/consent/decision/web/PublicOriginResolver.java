package com.evpnc.consent.decision.web;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Derives public URLs from {@code PUBLIC_BASE_URL} or trusted forwarded request headers
 * without hardcoded ports or hostnames (Twelve-Factor III and VII).
 */
@Component
public class PublicOriginResolver {

    // 12f-allow: loopback hostname classification for local-issuer production guard
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");
    private final String configuredPublicBaseUrl;

    public PublicOriginResolver(@Value("${evpnc.app.public-base-url:}") String configuredPublicBaseUrl) {
        this.configuredPublicBaseUrl = trimTrailingSlash(configuredPublicBaseUrl);
    }

    public String resolveOrigin(HttpServletRequest request) {
        if (!configuredPublicBaseUrl.isBlank()) {
            return configuredPublicBaseUrl;
        }
        String proto = firstHeader(request, "X-Forwarded-Proto");
        String host = firstHeader(request, "X-Forwarded-Host");
        if (proto != null && host != null) {
            return proto + "://" + host;
        }
        String scheme = request.getScheme();
        String serverName = request.getServerName();
        int port = request.getServerPort();
        boolean defaultPort = ("http".equalsIgnoreCase(scheme) && port == 80)
                || ("https".equalsIgnoreCase(scheme) && port == 443)
                || port <= 0;
        return defaultPort ? scheme + "://" + serverName : scheme + "://" + serverName + ":" + port;
    }

    public String publicUrl(HttpServletRequest request, String path) {
        String normalizedPath = path.startsWith("/") ? path : "/" + path;
        return resolveOrigin(request) + normalizedPath;
    }

    public static boolean isLoopbackOrigin(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(rawUrl.trim());
            String host = uri.getHost();
            return host != null && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static String firstHeader(HttpServletRequest request, String name) {
        String raw = request.getHeader(name);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        int comma = raw.indexOf(',');
        return (comma >= 0 ? raw.substring(0, comma) : raw).trim();
    }

    private static String trimTrailingSlash(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}

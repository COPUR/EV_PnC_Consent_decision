FROM eclipse-temurin:25-jdk-alpine@sha256:22edbb1021420ae6e248519d1af07577742314d67d4c60fcbb2e285b7e47fa78 AS builder
WORKDIR /workspace
COPY gradlew settings.gradle build.gradle ./
COPY gradle ./gradle
COPY config ./config
COPY src ./src
RUN chmod +x ./gradlew && ./gradlew bootJar --no-daemon -x check && mkdir -p /workspace/keys

# gcr.io/distroless/java25-debian12:nonroot has no published tags; pinned to java25-debian13:nonroot digest
FROM gcr.io/distroless/java25-debian13:nonroot@sha256:1824306a43ade0e23658a606e8b6bd4422778a5e5d437cfc7c4035dce32396ca
WORKDIR /app
COPY --from=builder --chown=65532:65532 /workspace/build/libs/*.jar /app/app.jar
COPY --from=builder --chown=65532:65532 /workspace/keys /var/lib/evpnc/keys
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

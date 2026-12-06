FROM eclipse-temurin:26-jdk-alpine@sha256:7cc9b8649a735f80bb5216e135306c4b9ab428db2893d770c4516f469fa08623 AS builder
WORKDIR /workspace
COPY gradlew settings.gradle build.gradle ./
COPY gradle ./gradle
COPY config ./config
COPY src ./src
RUN chmod +x ./gradlew && ./gradlew bootJar --no-daemon -x check

FROM eclipse-temurin:26-jre-alpine@sha256:158186ab168dc35e5a8e799f6195eef61d57a86a73348fc3a1188317fc40f01c
WORKDIR /app
COPY --from=builder /workspace/build/libs/*.jar /app/app.jar
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh && mkdir -p /var/lib/evpnc/keys && chown -R 10001:10001 /app /var/lib/evpnc
USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/docker-entrypoint.sh"]

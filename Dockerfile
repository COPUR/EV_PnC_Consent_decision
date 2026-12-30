FROM eclipse-temurin:25-jdk-alpine AS builder
WORKDIR /workspace
COPY gradlew settings.gradle build.gradle ./
COPY gradle ./gradle
COPY config ./config
COPY src ./src
RUN chmod +x ./gradlew && ./gradlew bootJar --no-daemon -x check

FROM gcr.io/distroless/java25-debian12:nonroot
WORKDIR /app
COPY --from=builder /workspace/build/libs/*.jar /app/app.jar
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

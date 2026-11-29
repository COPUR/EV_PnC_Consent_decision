FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
COPY build/libs/*.jar /app/app.jar
USER 10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

# Build context: repository root (needs contracts/).
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY backend/pom.xml backend/pom.xml
RUN mvn -f backend/pom.xml -q dependency:go-offline
COPY backend/src backend/src
RUN mvn -f backend/pom.xml -q -DskipTests package

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 medsecure && mkdir -p /data/artifacts && chown medsecure /data/artifacts
WORKDIR /app
COPY --from=build /src/backend/target/medsecure-backend-*.jar /app/medsecure.jar
COPY contracts /app/contracts
USER medsecure
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/medsecure.jar"]

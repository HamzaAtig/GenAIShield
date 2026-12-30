# Built from the root of the repository.
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY modules modules
RUN mvn -B -q -DskipTests -pl modules/app-api -am package

FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system app && mkdir logs && chown app logs
COPY --from=build /src/modules/app-api/target/app-api-*-boot.jar app.jar
USER app
ENTRYPOINT ["java", "-jar", "app.jar"]

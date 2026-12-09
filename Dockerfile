FROM maven:3.9.11-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml ./
COPY src ./src
RUN mvn -B -DskipTests package
FROM eclipse-temurin:21-jre
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends fontconfig fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/edcms.jar /app/edcms.jar
COPY public ./public
ENV EDCMS_HOSTED=true PORT=3000
EXPOSE 3000
USER 10001
CMD ["java", "-Djava.awt.headless=true", "-jar", "/app/edcms.jar"]

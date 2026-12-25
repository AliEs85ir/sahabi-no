FROM docker-mirror.liara.ir/library/maven:3.9-eclipse-temurin-17 AS build

WORKDIR /build
COPY services/pcap_analyzer/pom.xml /build/pom.xml
RUN mvn -B -q dependency:go-offline

COPY services/pcap_analyzer/src /build/src
RUN mvn -B -q -DskipTests package

FROM docker-mirror.liara.ir/library/eclipse-temurin:17-jre

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /build/target/pcap-analyzer.jar /app/pcap-analyzer.jar

ENTRYPOINT ["java", "-jar", "/app/pcap-analyzer.jar"]

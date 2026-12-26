# Bouncy Castle on Java 21, with a cut-down Java that holds only the modules it needs.
FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS build
WORKDIR /src
COPY jars.sha256 .
# extra_ca is only for computers whose antivirus or company proxy signs web traffic again. Without it nothing changes.
RUN --mount=type=secret,id=extra_ca,required=false \
    cat /etc/ssl/certs/ca-certificates.crt $(ls /run/secrets/extra_ca 2>/dev/null) > /tmp/ca.pem \
 && for jar in $(cut -c67- jars.sha256); do a=${jar%-1.87.jar}; \
      curl -fsSL --retry 3 --cacert /tmp/ca.pem -o "$jar" "https://repo1.maven.org/maven2/org/bouncycastle/$a/1.87/$jar" || exit 1; done \
 && sha256sum -c jars.sha256 && rm /tmp/ca.pem
RUN jlink --add-modules java.base,java.naming,java.sql,jdk.crypto.ec --strip-debug --no-man-pages --no-header-files --compress zip-6 --generate-cds-archive --output /jre
COPY Reader.java Repro.java ./
RUN mkdir /app && javac -J-Xmx300m -cp bcprov-jdk18on-1.87.jar -d /app Reader.java Repro.java && cp *.jar /app/

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
COPY --from=build /jre /opt/jre
COPY --from=build /app /app
ENV PATH=/opt/jre/bin:/usr/local/bin:/usr/bin:/bin CLASSPATH=/app:/app/bcprov-jdk18on-1.87.jar
USER nobody
EXPOSE 7000
CMD ["java", "-Xmx160m", "-Xss1m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "Reader"]

FROM liangnianzhi/reader.hectorqin:latest-20250525 AS reader-base
FROM eclipse-temurin:8-jre-jammy
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=reader-base /app/bin/reader.jar /app/bin/reader.jar
COPY src /app/src
COPY static /app/static
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh && useradd --create-home --uid 10001 reader && mkdir -p /storage /logs && chown -R reader:reader /app /storage /logs
ENV PYTHONPATH=/app READER_STORAGE=/storage READER_DB=/storage/webdav-import/state.sqlite3 READER_SERVER_PORT=8081
EXPOSE 8080
ENTRYPOINT ["/app/entrypoint.sh"]

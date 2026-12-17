#!/bin/bash
set -eu
cd /
mkdir -p /logs /storage
chown -R reader:reader /storage /logs 2>/dev/null || true
runuser -u reader -- true
reader_pid= webdav_pid=
start_reader() {
  runuser -u reader -- java -Dserver.address=127.0.0.1 -Dserver.port=8081 -Dreader.server.port=8081 -jar /app/bin/reader.jar --server.address=127.0.0.1 --server.port=8081 --reader.server.port=8081 >>/logs/reader.log 2>&1 & reader_pid=$!
}
stop_all() { trap - TERM INT EXIT; [ -z "${reader_pid}" ] || kill "${reader_pid}" 2>/dev/null || true; [ -z "${webdav_pid}" ] || kill "${webdav_pid}" 2>/dev/null || true; }
trap stop_all TERM INT EXIT
start_reader
runuser -u reader -- python3 -m src >>/logs/webdav.log 2>&1 & webdav_pid=$!
while kill -0 "$reader_pid" 2>/dev/null && kill -0 "$webdav_pid" 2>/dev/null; do
  if [ -f "${READER_RESTART_SIGNAL:-/tmp/reader-restart}" ]; then rm -f "${READER_RESTART_SIGNAL:-/tmp/reader-restart}"; kill "$reader_pid" 2>/dev/null || true; wait "$reader_pid" 2>/dev/null || true; start_reader; fi
  sleep 1
done
exit 1

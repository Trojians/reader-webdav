# Reader WebDAV image

This image keeps the legacy Java Reader from `hectorqin/reader:latest` and adds a Python standard library WebDAV gateway in the same container. Reader runs with working directory `/`: the legacy configuration uses `workDir="."`, so the mounted `/storage` and `/logs` locations remain compatible. Reader listens on `127.0.0.1:8081`; the gateway listens on `8080`, injects a `WebDAV Import` link into Reader HTML, proxies normal requests, ranges, and WebSocket upgrades, and serves `/webdav-import/`. The legacy jar reads its port from `reader.server.port`; the generic Spring `server.port` setting does not configure it. The image sets `READER_SERVER_PORT=8081` by default, and that environment variable can override the Reader port when the gateway backend is changed together with it.

## Implemented features

- Multiple encrypted WebDAV sources with URL validation, configurable private network policy, connection tests, default roots, credentials, read only state, per source scan intervals, and optional post import MOVE into the `Imported` folder.
- Browse, recursive scan, search, sorting by name, size, or modified time in either direction, multi select, resumable downloads, retries, worker limits, progress logs, and supported `txt`, `epub`, `mobi`, `zip`, and explicit RAR failure reporting.
- TXT conversion for UTF 8, UTF 16, GBK/GB18030, and Big5; advertisement removal; chapter counting; filename parsing for Chinese author and volume conventions; and duplicate checks that re read `bookshelf.json` so deleted entries can be imported again.
- Legacy `loc_book` bookshelf entries with the expected metadata set, the Reader chapter title regex in `tocUrl`, computed chapter counts, `wordCount: null` for Reader to process, atomic writes, progress preserving replacement, and five timestamped backups.
- Read only sources can be browsed and imported. Backup writes reject read only sources with a clear error. Manual backup paths and optional timed backups use `BACKUP_PATH`, `BACKUP_INTERVAL_SECONDS`, and `BACKUP_SOURCE_IDS`.
- Chinese management UI for source editing, scanning, sorting, importing, job status, and WebDAV backup.

## Container and data

The Dockerfile starts from the official Reader image, copies its Java 8 jar, and adds Python 3.10. The entrypoint starts as root, repairs ownership on mounted `/storage` and `/logs`, then runs both child processes as uid 10001 (`reader`). This keeps existing root owned volumes usable while avoiding writes as root. Reader data remains in `/storage`; importer state, downloads, and temporary backup files are under `/storage/webdav-import/`.

The repository does not contain the proprietary Reader jar or real credentials. Docker downloads the upstream image during build. Copy `.env.example` to `.env`, set a random `CREDENTIAL_KEY`, and configure sources. The compose example maps `5803:8080`, `/root/reader/storage:/storage`, and `/root/reader/logs:/logs` with `restart: unless-stopped`.

## Validation

The full local suite uses temporary storage and an in process mock WebDAV server:

```text
python -m unittest discover -s tests -v
Ran 23 tests ... OK
python -m py_compile src/service.py src/__main__.py src/__init__.py tests/test_service.py
bash -n entrypoint.sh
```

The tests cover import and browse, normalized WebDAV hrefs, long GBK and Big5 conversion samples, BOM and BOM less UTF 16, chapter counting, legacy bookshelf metadata, filename identity formats, duplicate replacement and progress retention, read only import versus backup, encrypted credentials, behavioral sorting in both directions, HTML injection, fixed length and chunked proxy forwarding with hop header filtering, root `/api/` proxying, encoded traversal rejection before network access, size limits, backup traversal protection, SSRF validation, and the pinned Reader port configuration.

## Build, deploy, and rollback

Build the single image with `docker build -t reader-webdav:latest .`. Copy `.env.example` to a private `.env`, set a random `CREDENTIAL_KEY`, review source settings, then start with `docker compose --env-file .env up -d`. Verify the WebDAV import page and the original Reader pages through port 5803. To roll back, stop the compose project, retag or restore the previous image, and start it with the same storage and logs mounts. The image contains the upstream Reader Java jar copied during the Docker build and this repository's WebDAV gateway; the repository does not redistribute the jar or upstream proprietary assets. Follow the upstream image license and terms for the Reader component.

## Known limits

RAR extraction requires an external extractor and therefore reports a clear failure. EPUB and MOBI files are copied into the Reader local book directory. Cover downloads remain delegated to Reader. WebDAV Basic and Digest challenge handlers are supported; servers requiring another authentication scheme remain outside this layer. Import writes `bookshelf.json` while Reader can write reading progress in memory, so a concurrent write window remains; the entrypoint repairs ownership on startup and a large existing volume can make first startup take longer. No deployment or real credentials are included.

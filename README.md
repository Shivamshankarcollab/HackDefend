# HackDefend

HackDefend is an Android forensics and malware investigation backend. It provides case management, evidence ingestion, SHA-256 integrity checks, chain-of-custody logging, a unified forensic timeline, SQLite deleted-data recovery, and static APK analysis with case-wide correlation.

| Directory | Purpose |
| --- | --- |
| `backend/` | FastAPI app, SQLite schema, and evidence service |
| `frontend/` | Reserved for React, Vite, and Tailwind CSS |
| `sample_data/` | Synthetic dump generator and local test artifacts |

## Run locally

From the project root on macOS or Linux, with Python 3.11 or newer:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open [Swagger UI](http://127.0.0.1:8000/docs). Startup creates `backend/forensics.db` and `backend/storage/`. Set `FORENSICS_DATA_DIR` before starting Uvicorn to keep both in a different directory. CORS allows `http://localhost:5173` and `http://localhost:3000`.

## Step 1 · Evidence ingestion in Swagger UI

1. Expand `POST /api/cases`, click **Try it out**, and submit the body below. Copy the returned `id`.
2. Run `GET /api/cases` and confirm the new case appears.
3. Run `POST /api/cases/{case_id}/upload` with the case ID. Under `files`, choose a file. Use **Add item** to attach more files to the same multipart request. The response includes each file's ID, size, SHA-256 hash, and `VERIFIED` status.
4. Run `GET /api/cases/{case_id}/evidence` to find the stored metadata.
5. Run `POST /api/cases/{case_id}/verify-integrity`. Compare each file's `expected_sha256` and `actual_sha256` and check the verification counts.
6. Run `GET /api/cases/{case_id}/audit-logs`. For an unchanged upload, expect `CASE_CREATED`, one `FILE_UPLOADED` event per file, and `INTEGRITY_CHECK_PASSED`.

```json
{
  "name": "Android demo investigation",
  "investigator_name": "Demo Investigator",
  "description": "Local smoke test"
}
```

Use an optional `X-Actor` header on upload and verification to record an operator name. By default these operations use the case investigator. For a case with zero files, verification returns zero counts and records `INTEGRITY_CHECK_SKIPPED`.

## Evidence storage

The backend streams uploaded bytes in 1 MiB chunks and stores each file at `storage/{case_id}/{evidence_id}` with owner-read-only file permissions on POSIX. `stored_path` is relative to `storage/`. Original filenames are stored in metadata, and the file type is inferred from the filename. Duplicate filenames produce separate evidence records. The API provides no endpoints for modifying evidence bytes or audit entries.

Verification preserves the original SHA-256 hash and records the latest status. A mismatched, missing, unreadable, or invalidly located file is marked `TAMPERED` with a reason in the report. Verification serializes database writes while hashing so the report and status updates use the same case snapshot. Reads can continue during the check.

This foundation is intended for local use. Operator labels are self-reported, file permissions can be overridden by privileged users, and the SQLite audit log can be changed by anyone with direct write access to the database. An abrupt process exit before the upload transaction commits can leave unindexed files in storage.


### Trust in derived findings

Timeline events, recovered records, and APK findings show `evidence_integrity_status` and `trusted`. Evidence that fails verification makes its existing findings untrusted. A failed source check while parsing or analyzing also updates integrity status when the source is missing, unreadable, mislocated, or fails the hash check. Findings remain available for review. APK graph edges and clusters are untrusted when any member APK is untrusted. The anomaly summary identifies how many events are untrusted and marks the overall summary accordingly. When the original bytes are restored, run integrity verification to re-establish trust. Audit entries keep their historical meaning.

## Tests

From the project root, in the virtual environment:

```sh
python -m pip install -r backend/requirements-dev.txt
python -m pytest -ra
```

The suite generates its own synthetic evidence in a temporary directory. The real APK check scans `sample_data/real_apks/` for local APK files and is skipped when there are none. Use `python -m pytest -ra -s tests/test_apks.py` to display the per-APK analyzer result and fallback diagnostics.

## Step 2 · Timeline and clock skew in Swagger UI

From the project root, generate the synthetic dump after installing the backend requirements.

```sh
.venv/bin/python sample_data/generate_sample_dump.py
```

Start the server using the commands above and open [Swagger UI](http://127.0.0.1:8000/docs). Startup adds the timeline tables to an existing Step 1 database.

1. Create a new case using `POST /api/cases` and copy its ID. Use `POST /api/cases/{case_id}/upload` to attach `sms_calls.db`, `dns_logs.csv`, `logcat.txt`, and `filesystem_meta.json` from `sample_data/demo_case/` to that case.
2. Run `POST /api/cases/{case_id}/parse-timeline` with the body below. Expect 13 events, five events with anomalies, and six total flags. Repeating the request keeps the same event IDs.
3. Run `GET /api/cases/{case_id}/timeline` with `source_type=logcat` and `anomaly_only=true`. Expect four logcat records flagged `AMBIGUOUS_TZ`, one of which also has `LOG_GAP_DETECTED`. Search for `c2-lab` to locate the synthetic DNS hit on a reserved `.example` domain.
4. Run `GET /api/cases/{case_id}/time-anomalies`. Expect four `AMBIGUOUS_TZ` flags, one `LOG_GAP_DETECTED`, and one `TIME_STOMPING`.
5. Run `POST /api/cases/{case_id}/clock-skew` with the second body below. The first SMS now has an adjusted UTC value of `2025-07-16T08:00:00.000000Z`. Its normalized UTC value remains `2025-07-16T08:05:00.000000Z`. Use `source_type=sms`, `end_utc=2025-07-16T08:00:00Z`, and `use_adjusted=true` to find it using the corrected time.
6. Run `GET /api/cases/{case_id}/audit-logs` to check the `TIMELINE_PARSED` and `CLOCK_SKEW_UPDATED` entries. Set the offset to `0` with an actor and note to clear the adjusted time columns.

Parse body

```json
{
  "fallback_year": 2025,
  "naive_timezone": "UTC"
}
```

Clock skew body

```json
{
  "clock_skew_offset_seconds": -300,
  "anchor_note": "Matched against bank SMS server log",
  "actor": "Demo Investigator"
}
```

### Timestamp and parsing conventions

- The parser verifies a temporary copy of each artifact against the recorded upload hash. The parse response reports skipped, unreadable, malformed, and integrity-failed files individually. An unsuccessful reparse leaves any earlier extraction for that artifact available. SQLite input should be a consolidated database snapshot. Separate WAL files and uncommitted records are outside this parser's scope.
- CSV and JSON recognize common timestamp fields. JSON accepts an array of records, a single record, common array wrappers, and line-delimited records in `.jsonl` and `.ndjson`. Use JSON Lines for large logs because ordinary JSON documents are loaded into memory. SQLite recognizes `sms`, `calls`, `urls`, `visits`, and `history`.
- To disambiguate numeric timestamps, use columns such as `timestamp_ms`, `timestamp_sec`, or `webkit_us`. Known Android and Chromium columns have format hints. Other numeric values use magnitude to distinguish seconds, milliseconds, and modern WebKit timestamps.
- Offset-free timestamps use the requested IANA timezone, which defaults to UTC, and receive `AMBIGUOUS_TZ`. Yearless logcat uses `fallback_year` or the evidence upload year in that timezone. An in-file December-to-January transition advances the year. Invalid timestamps stay in the timeline with null date fields and sort last. `raw_timestamp` retains the input token, including JSON numeric precision. `raw_payload` is a JSON string containing the original record or logcat line.
- Future-time checks use each file's upload time. A gap greater than two hours flags the later event within a single logcat, DNS, or network stream in an artifact. These flags guide investigation and require corroboration.
- The saved offset applies to SMS, call logs, browser history, and logcat, plus SQLite-carved rows attributed to a supported phone table. DNS, network, generic, and filesystem records without phone clock provenance use normalized time. Earlier external adjustments are cleared at startup. Anomaly flags use normalized time. Timeline filters are inclusive and use normalized UTC by default. With `use_adjusted=true`, sorting and time-range filters use adjusted UTC where available. Parsing and skew updates serialize database writes while normal API reads remain available.


## Step 3 · SQLite recovery and APK analysis in Swagger UI

Install the updated requirements and generate the complete fixture set from the project root.

```sh
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python sample_data/generate_sample_dump.py
```

Start Uvicorn using the commands above. Startup adds the recovery and APK tables to existing databases. In [Swagger UI](http://127.0.0.1:8000/docs), create a fresh case and upload `sms_calls.db`, `FakeBank_Update.apk`, and `System_Helper.apk` from `sample_data/demo_case/`. Upload all six files to combine this walkthrough with Step 2.

1. Run `POST /api/cases/{case_id}/carve-deleted`. Expect two recovered SMS fragments and two new timeline events. The recovered OTP has a source table hint of `sms`, a byte offset, a phone number, a URL, and a Unix millisecond timestamp.
2. Run `GET /api/cases/{case_id}/recovered` to retrieve the stored results. Run `GET /api/cases/{case_id}/timeline?source_type=sqlite_carved&anomaly_only=true` to see the corresponding `DELETED_RECOVERED` events and both timezone views. Rerunning the carve keeps the same artifacts and adds zero duplicate events.
3. Run `POST /api/cases/{case_id}/analyze-apks`. Expect two analyses. FakeBank Update has a Base64 indicator decoded to `http://c2-drop.evil-ops.net/exfil`; System Helper contains the same value in plain text.
4. Run `GET /api/cases/{case_id}/apks` to inspect permissions, exported components, certificates, and the reason-by-reason risk scores. The fixture scores are 96 for FakeBank Update and 50 for System Helper.
5. Run `GET /api/cases/{case_id}/apk-attribution`. Expect two nodes, one link, and one cluster. The link lists the shared certificate SHA-256, `c2-drop.evil-ops.net`, and the shared risky permission combination.
6. Run `GET /api/cases/{case_id}/audit-logs` and verify `SQLITE_CARVING_COMPLETED` and `APK_ANALYSIS_COMPLETED`. Both requests accept the optional `X-Actor` header.

### Analysis conventions

- Both operations analyze hash-verified working copies. The carver inspects b-tree unallocated gaps, freeblocks, and freelist pages. It compares candidate text against live rows and treats table hints and confidence as inferences. Timestamps from findings at or above 0.85 confidence enter the timeline. Recovery depends on the bytes that remain after deletion. [SQLite database file format](https://www.sqlite.org/fileformat.html)
- APK analysis uses Androguard and a ZIP, XML, and string-scan fallback for minimal or partially readable packages. Risk points describe static indicators. The score is capped at 100. Attribution links report shared observations and require corroboration before assigning ownership. Signer certificates are extracted for comparison, and the analysis does not perform comprehensive APK signature validation. [Androguard APK parser](https://github.com/androguard/androguard/blob/v4.1.4/androguard/core/apk/__init__.py)
- The signed fixtures contain a text manifest and a DEX string table with no executable methods. The URL is a test string and analysis does not contact it. The generator creates a fresh signing certificate for each run and uses it for both files.

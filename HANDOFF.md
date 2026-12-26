# HackDefend Handoff

## Project & Goal
- **Name:** HackDefend
- **Problem statement:** "Mobile Evidence Timeline Generator & APK Security, Spyware and Infrastructure Analysis"
- **Rule:** Do not rebuild or restructure the existing project. Build forward from the current codebase.
- **Snapshot date:** 2026-12-26 (Phase 2 refinements and Phase 3 Streamlit UI complete; `aapt2`/`apksigner` installation deferred by user).

## Non-Negotiable Rules
- No hardcoded results in the app.
- Never claim data was sent without a recorded event supporting that claim.
- Never say "court admissible" or "confirmed malware".
- Do not add features outside the agreed plan.
- Preserve existing code structure (`backend/app/`, `tests/`, `sample_data/`).

## Repository State & Git History
- `3882e56` — `chore: baseline existing project`
- `eb0f14a` — `fix: establish HackDefend phase 1 evidence safeguards` (21 files changed, +499 / -55)
- `b1c7814` — `feat: complete phase 1 real APK checks and source locators` (11 files changed, +411 / -19)
- `a7dfd66` — `fix: skip binary media and separate bundled APK addresses` (5 files changed, +134 / -17)
- `94f66fd` — `feat: add phase 2 attack story and align synthetic dump` (6 files changed, +572 / -78)
- `e91b2fc` — `fix: sort attack story, label recovered/bundled items, show match basis` (3 files changed, +308 / -131)
- `388fd53` — `feat: add phase 3 Streamlit UI with warm non-blue theme` (4 files changed, +650 / -6)
- Next commit (`HEAD` after this handoff update): UI bugfix + `AppTest` suite (`frontend/app.py`, `tests/test_frontend.py`, `HANDOFF.md`).
- `backend/forensics.db` and `backend/storage/` do not currently exist (no persisted local runtime DB/uploads in the workspace).

### Layout
- `backend/app/main.py` — FastAPI app (`title="HackDefend"`, `version="0.3.0"`), lifespan initializes SQLite DB, creates `storage/`, and runs `clear_external_adjustments()`.
- `backend/app/database.py` — SQLite WAL (`synchronous = FULL`, `foreign_keys = ON`). Tables: `cases`, `evidence_files`, `audit_logs`, `timeline_events`, `case_time_settings`, `recovered_artifacts`, `apk_analyses`.
- `backend/app/schemas.py` — Shared Pydantic models (`Case`, `EvidenceFile`, `EvidenceTrust`, `IntegrityStatus`, `VerificationIssue`, `AuditAction`, `VerificationReport`, `AuditLog`).
- `backend/app/repository.py` — Case, evidence, audit log, and `record_snapshot_integrity_failure()` DB helpers.
- `backend/app/timeline_models.py` — Timeline models, `SourceType`, `PHONE_CLOCK_SOURCES`, `PHONE_CLOCK_TABLES`, `uses_phone_clock()`, `AnomalyReport`.
- `backend/app/timeline_repository.py` — Event upsert, stream-gap detection, `stored_event_uses_phone_clock()`, `clear_external_adjustments()`, filtered queries, `anomaly_report()`.
- `backend/app/module3_models.py` — Recovery, APK analysis, risk reason, and attribution graph models.
- `backend/app/module3_repository.py` — Persistence and integrity-joined reads for `recovered_artifacts` and `apk_analyses`.
- `backend/app/routers/cases.py` — Case, upload, evidence, verification, and audit endpoints.
- `backend/app/routers/timeline.py` — Timeline parse, list, clock skew, and anomaly endpoints.
- `backend/app/routers/module3.py` — Carving, recovered list, APK analysis, APK list, and attribution graph endpoints.
- `backend/app/services/storage.py` — File type classification, streaming SHA-256 save (1 MiB chunks, `0o400` POSIX permissions), symlink/non-regular file guards.
- `backend/app/services/evidence.py` — Evidence ingestion and integrity verification.
- `backend/app/services/evidence_snapshot.py` — `copy_verified_evidence()` with `ArtifactError` and `SnapshotIntegrityError`.
- `backend/app/services/time_normalizer.py` — `unix_sec`, `unix_ms`, `webkit_us`, `iso8601`, `logcat`, `invalid` normalization; UTC/IST formatting; anomaly enums (`DELETED_RECOVERED`, `FUTURE_TIMESTAMP`, `TIME_STOMPING`, `LOG_GAP_DETECTED`, `AMBIGUOUS_TZ`, `EPOCH_ZERO_OR_INVALID`).
- `backend/app/services/timeline_parsers.py` — SQLite (`sms`, `calls`, `urls`, `visits`, `history`), CSV, JSON/JSONL/NDJSON, and logcat (`.logcat`, `logcat`, `logcat.txt`, `logcat.log`, plus `.txt`/`.log` with logcat timestamps).
- `backend/app/services/timeline.py` — Per-artifact savepoint parsing, clock-skew application, and `update_skew()`.
- `backend/app/services/sqlite_carver.py` — Freelist, unallocated b-tree gap, and freeblock carving; live-row exclusion; URL/phone/epoch extraction; confidence threshold `HIGH_CONFIDENCE = 0.85`.
- `backend/app/services/deobfuscator.py` — Plain network IOC extraction (URL/IPv4/domain with allowlist) and hex/Base64 decoding.
- `backend/app/services/apk_analyzer.py` — ZIP inspection (skips binary media suffixes), manifest parsing + `scan_manifest_iocs()`, `DEX` / `ARSCParser` / XML string extraction with fallback warnings, `source_file` on every address, separation of code/manifest (`extracted_iocs`/`deobfuscated_iocs`) from bundled data (`bundled_iocs`/`bundled_deobfuscated_iocs`), certificate extraction via `APK(..., skip_analysis=True)`, risk scoring (code/manifest only, capped at 100), and multi-APK attribution links/clusters (code/manifest only).
- `backend/app/services/attack_story.py` — Dynamically joins `timeline_events`, `apk_analyses`, and `evidence_files` into chronologically sorted timeline steps (`sms_link`, `dns_lookup`, `app_install`, `app_launch`, `later_otp`, `data_transmission`) plus a separate `app_facts` section (declared permissions, risk score, `match_basis`: `"package name and hash"` or `"package name only"`). Marks deleted-space messages `"recovered"`, live events `"recorded"`, and missing steps `"not confirmed"`. Shows bundled-data addresses that also appear in SMS/DNS labelled `"found in bundled data"` without raising risk score. Includes `raw_payload` for inspecting original records.
- `backend/app/services/evidence_analysis.py` — Orchestrates hash-verified snapshot carving and APK analysis, recording snapshot integrity failures.
- `backend/requirements.txt` — `fastapi`, `uvicorn`, `pydantic`, `python-multipart`, `tzdata`, `androguard>=4.1.3,<5`, `cryptography>=46`, `defusedxml`, `loguru`. (No `streamlit` or PDF library installed yet.)
- `backend/requirements-dev.txt` — `-r requirements.txt`, `pytest>=8,<10`, `starlette>=1.1,<2`, `httpx2>=2,<3`.
- `pytest.ini` — `testpaths = tests`, `pythonpath = backend .`.
- `frontend/` — Streamlit UI (`app.py`, `requirements.txt`, `.streamlit/config.toml`) using existing FastAPI endpoints with warm non-blue/non-neon theme. Pages: Attack Story (default), Create Case & Upload, Timeline, APK Findings, Link Graph.
- `sample_data/generate_sample_dump.py` — Synthetic generator (parameterized `main(output_dir: Path = DEMO_DIR)`).
- `sample_data/demo_case/` — Gitignored pre-generated synthetic fixtures: `FakeBank_Update.apk` (2935 B), `System_Helper.apk` (2891 B), `dns_logs.csv` (306 B), `filesystem_meta.json` (367 B), `logcat.txt` (416 B), `sms_calls.db` (12288 B).
- `sample_data/real_apks/` — Gitignored (explicitly listed in `.gitignore`) real open-source F-Droid APKs verified against official `https://f-droid.org/repo/index-v2.json` (which itself matched `entry.json` SHA-256 `6fb4a8ad167e4279d4aba41fb09e58db11fe513c77b00680b68f6d061a2032ff`). Never installed or executed.
- `tests/` — `conftest.py`, `test_apks.py`, `test_cases.py`, `test_provenance.py`, `test_timeline.py`.

### Existing API Endpoints (16 total)
- `POST /api/cases` (201)
- `GET /api/cases`
- `POST /api/cases/{case_id}/upload` (201)
- `GET /api/cases/{case_id}/evidence`
- `POST /api/cases/{case_id}/verify-integrity`
- `GET /api/cases/{case_id}/audit-logs`
- `POST /api/cases/{case_id}/parse-timeline`
- `GET /api/cases/{case_id}/timeline`
- `POST /api/cases/{case_id}/clock-skew`
- `GET /api/cases/{case_id}/time-anomalies`
- `POST /api/cases/{case_id}/carve-deleted`
- `GET /api/cases/{case_id}/recovered`
- `POST /api/cases/{case_id}/analyze-apks`
- `GET /api/cases/{case_id}/apks`
- `GET /api/cases/{case_id}/apk-attribution`
- `GET /api/cases/{case_id}/attack-story`

### Local Environment & Tooling
- Python in `.venv`: `3.14.2` (system `python` and `pytest` are not on `PATH`; use `.venv/bin/python` and `.venv/bin/pytest`).
- SQLite: `3.50.4`.
- Key installed packages: `fastapi 0.168.5`, `androguard 4.1.4`, `apkInspector 1.4.0`, `cryptography 51.0.1`, `defusedxml 0.7.1`, `pydantic 2.14.4`, `pytest 9.2.0`, `starlette 1.11.2`, `httpx2 2.18.2`.
- `aapt2`: **not found** on `PATH`, `/opt/homebrew/bin/`, `/opt/homebrew/share/android-commandlinetools/build-tools`, or `~/Library/Android/sdk/build-tools`.
- `apksigner`: **not found** in any of those locations.
- `/opt/homebrew/bin/brew` is installed; `/usr/bin/java` is the macOS stub (`Unable to locate a Java Runtime`).
- `sample_data/real_apks/` now exists (gitignored) with 3 verified F-Droid APKs.

### Downloaded Real F-Droid APKs (not installed or executed)
| App | Package | Version | Source URL | Size (B) | SHA-256 (matches F-Droid `index-v2.json`) |
| --- | --- | --- | --- | --- | --- |
| LibreSpeed | `com.dosse.speedtest` | `demo-1.2.3` | `https://f-droid.org/repo/com.dosse.speedtest_9.apk` | `324868` | `c3056ecf5dd4a0b543a6b46f4465e0336f6d74a584118580258e053d4097114a` |
| Currency | `org.billthefarmer.currency` | `1.58` | `https://f-droid.org/repo/org.billthefarmer.currency_158.apk` | `624523` | `fb2583289e09bea7f1c8c3ed742db3a118769f7dc9df312adcb88a3d198a21aa` |
| URLCheck | `com.trianguloy.urlchecker` | `3.5` | `https://f-droid.org/repo/com.trianguloy.urlchecker_47.apk` | `1188565` | `ddcbf344519bff30db9550d16f37104150b816ed401f95370d551f183a9e5520` |

### Real APK Domain Noise Fix (Before vs. After, commit `a7dfd66`)
| APK | Before (unique domains) | After (code/manifest) | After (bundled data) | After (total unique) | Risk Score Before -> After |
| --- | --- | --- | --- | --- | --- |
| `com.dosse.speedtest_9.apk` | `1` | `0` | `1` | `1` | `10` -> `0` |
| `org.billthefarmer.currency_158.apk` | `14` (8 PNG noise) | `1` (`www.ecb.europa.eu`) | `6` | `6` | `10` -> `10` |
| `com.trianguloy.urlchecker_47.apk` | `203` (3 PNG noise) | `43` | `165` | `200` | `10` -> `10` |

### Latest Test Run
`.venv/bin/pytest -v -ra`: **`29 passed in 3.04s`** (0 failed, 0 skipped). Includes `tests/test_frontend.py` using `streamlit.testing.v1.AppTest` against a live `uvicorn` backend (opens all 5 pages, clicks all 5 action buttons, asserts zero exceptions and zero `DeltaGenerator` text, checks APK-only timeline guidance using `sample_data/real_apks/com.dosse.speedtest_9.apk`, and verifies `APK Findings` displays `com.dosse.speedtest`). Live CLI check with `uvicorn` + `streamlit run --server.headless true` also passed (`200 ok`).

## Phase 1 Verification & Discrepancies Found

### Confirmed Matches
- Git commits match: original baseline `3882e56`, Phase 1 `eb0f14a`.
- Tests match: `15 passed, 1 skipped`.
- Both synthetic APKs (`FakeBank_Update.apk`, `System_Helper.apk`) hit `MANIFEST_TEXT_XML_FALLBACK` because `generate_sample_dump.py` writes plain text XML into `AndroidManifest.xml`.
- Clock skew applies only to `sms`, `call_log`, `browser`, `logcat`, and `sqlite_carved` events whose `source_table_hint` (in `raw_payload` JSON) matches `{"sms", "calls", "history", "urls", "visits"}` case-insensitively. Startup runs `clear_external_adjustments()` to clear previously adjusted timestamps on non-phone-clock events.
- Derived read models (`TimelineEvent`, `RecoveredArtifact`, `ApkAnalysis`, `AttributionNode`, `ArtifactParseResult`, `EvidenceAnalysisResult`) inherit `EvidenceTrust` (`evidence_integrity_status` joined live from `evidence_files` + computed `trusted`). `AttributionLink.trusted` requires both endpoints trusted; `AttributionCluster.trusted` requires all cluster members trusted; `AnomalyReport.trusted` requires `untrusted_events == 0`.
- Snapshot integrity failures (`INVALID_STORAGE_PATH`, `EVIDENCE_TAMPERED`, `FILE_MISSING`, `FILE_UNREADABLE`, `HASH_OR_SIZE_MISMATCH`) transition `evidence_files.integrity_status` to `TAMPERED` and log `INTEGRITY_CHECK_FAILED` once per transition.
- Wording scan (`court`, `admissible`, `confirmed malware`, `exfiltrat`, `data was sent`, `hardcod`) across `README.md`, `backend/`, `sample_data/generate_sample_dump.py`, and `tests/` returned zero matches.

### Changes Completed in This Turn (Finishing Phase 1)
1. Created `sample_data/real_apks/`, added `sample_data/real_apks/` explicitly to `.gitignore`, downloaded 3 small F-Droid APKs (`LibreSpeed`, `Currency`, `URLCheck`), and verified all 3 SHA-256 hashes and byte sizes against F-Droid's official `index-v2.json` (verified against `entry.json`).
2. Updated `tests/test_apks.py::test_real_apk_analysis` to **fail if any fallback parser warning is emitted** and to print package name, permission count, certificate SHA-256, extracted domains, risk score, and warnings.
3. Added `scan_manifest_iocs()` in `backend/app/services/apk_analyzer.py` to scan parsed `AndroidManifest.xml` text and attributes for URLs, IPs, decoded Base64/hex IOCs, and domains (including wildcard `android:host="*.example.com"`), while skipping bare-domain extraction on Android identifier attributes (`package`, `name`, `authorities`, etc.) and skipping version attributes (`versionName`, etc.) so `1.2.3.4` is not misread as an IP. Added `test_manifest_addresses_are_scanned`.
4. Added nullable `source_locator TEXT` to `timeline_events` in `backend/app/database.py` (with `ALTER TABLE` migration for legacy DBs), `TimelineEvent.source_locator`, `ParsedRecord.source_locator`, and persistence/upsert in `timeline_repository.py`, `timeline.py`, `timeline_parsers.py`, and `evidence_analysis.py` without changing `entry.locator` (existing event UUIDs stay stable). Formats: `{table}:rowid:{rowid}` (or `{table}:row:{n}` for `WITHOUT ROWID`), `line:{line_num}` (CSV/JSONL/NDJSON/logcat), `record:{n}` (JSON array/wrapper/object), and `{table_hint}:offset:{byte_offset}` / `offset:{byte_offset}` (carved SQLite). Added `test_source_locator_saved_and_returned` and `test_source_locator_migration_from_legacy_schema`.

### Still Pending / Known Caveats
1. **`aapt2` and `apksigner` verification is pending** because neither tool (nor a JDK) is installed yet. Awaiting user confirmation before running Homebrew install commands.
2. **Binary resource domain false positives:** In `org.billthefarmer.currency_158.apk`, raw text scanning of PNG files under `res/` produced short 2-letter-TLD false-positive domain hits (`rnl.rc` from `res/BR.png`, `d.uf`/`o.gb` from `res/Gd.png`, `c.id`/`x.wa` from `res/tk.png`). Not modified in this phase to keep scope minimal.
3. **Existing repo caveats unchanged from earlier audit:**
   - `frontend/` has a 0-byte `.gitkeep`; `README.md` and `main.py` CORS still reflect React/Vite (`localhost:5173`, `localhost:3000`) rather than Streamlit.
   - `pcap` files are uploadable but not parsed by timeline (`UNSUPPORTED_FILE_TYPE`).
   - `AnomalyReport` aggregates untrusted events into `total_events`/`anomalous_events`/`anomalies`/`by_flag`/`by_source` while flagging `untrusted_events` and `trusted`.
   - Top-level report containers (`CarvingReport`, `ApkAnalysisReport`, `TimelineParseReport`, `AttributionReport`) and `EvidenceFile` have no top-level `trusted` flag.
   - `tests/test_provenance.py` covers `HASH_OR_SIZE_MISMATCH` on `parse-timeline` and `analyze-apks` (not `carve-deleted` snapshot failure or `FILE_MISSING`/`FILE_UNREADABLE`/`INVALID_STORAGE_PATH` snapshot paths).
   - `timeline_parsers.infer_source()` lets CSV/JSON rows specify `source_type` explicitly, which `uses_phone_clock()` trusts.
   - `apk_analyzer.py` uses `zipfile.ZipFile` + `AXMLPrinter`/`DEX`/`ARSCParser` and `APK(..., skip_analysis=True)` for certificate extraction (no full cryptographic signature validation).
   - Synthetic `sample_data/demo_case/` still does not form an SMS-link -> install -> permission -> later-OTP sequence (needed for Phase 2).
   - `streamlit` and PDF export libraries are not in `backend/requirements.txt` or `.venv`.

## Remaining Plan
- **Phase 1 note:** `aapt2`/`apksigner` installation was deferred by the user; F-Droid `index-v2.json` corroborates package name, permission count, and signer SHA-256 for all 3 real APKs.
- **Phase 2:** **Done** (`GET /api/cases/{case_id}/attack-story`, consistent synthetic fixtures using `sync-update.demo-lab.example` and `test.forensics.bankupdate`).
- **Phase 3:** **Done** (`frontend/app.py`, `frontend/requirements.txt`, `frontend/.streamlit/config.toml`; warm earthy palette, zero blue or neon colours; Attack Story default page).
- **Phase 4:** For each flag show why suspicious, possible innocent reason, and next check. Add PDF report and IOC CSV export.

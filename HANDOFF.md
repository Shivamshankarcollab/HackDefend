# HackDefend Handoff

## Project & Goal
- **Name:** HackDefend
- **Problem statement:** "Mobile Evidence Timeline Generator & APK Security, Spyware and Infrastructure Analysis"
- **Rule:** Do not rebuild or restructure the existing project. Build forward from the current codebase.
- **Snapshot date:** 2026-12-26 (Phase 1 updates completed after `eb0f14a`; `aapt2`/`apksigner` verification still pending user approval to install).

## Non-Negotiable Rules
- No hardcoded results in the app.
- Never claim data was sent without a recorded event supporting that claim.
- Never say "court admissible" or "confirmed malware".
- Do not add features outside the agreed plan.
- Preserve existing code structure (`backend/app/`, `tests/`, `sample_data/`).

## Repository State & Git History
- `3882e56` — `chore: baseline existing project`
- `eb0f14a` — `fix: establish HackDefend phase 1 evidence safeguards` (21 files changed, +499 / -55)
- Next commit (`HEAD` after this handoff update): Phase 1 completion commit (`.gitignore`, `backend/app/database.py`, `backend/app/timeline_models.py`, `backend/app/timeline_repository.py`, `backend/app/services/timeline.py`, `backend/app/services/timeline_parsers.py`, `backend/app/services/evidence_analysis.py`, `backend/app/services/apk_analyzer.py`, `tests/test_apks.py`, `tests/test_timeline.py`, `HANDOFF.md`).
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
- `backend/app/services/apk_analyzer.py` — ZIP inspection, manifest parsing (text XML fallback or `AXMLPrinter`), `DEX` / `ARSCParser` / XML string extraction with fallback warnings, certificate extraction via `APK(..., skip_analysis=True)` (v3.1/v3/v2 + v1 JAR names), risk scoring (capped at 100), and multi-APK attribution links/clusters.
- `backend/app/services/evidence_analysis.py` — Orchestrates hash-verified snapshot carving and APK analysis, recording snapshot integrity failures.
- `backend/requirements.txt` — `fastapi`, `uvicorn`, `pydantic`, `python-multipart`, `tzdata`, `androguard>=4.1.3,<5`, `cryptography>=46`, `defusedxml`, `loguru`. (No `streamlit` or PDF library installed yet.)
- `backend/requirements-dev.txt` — `-r requirements.txt`, `pytest>=8,<10`, `starlette>=1.1,<2`, `httpx2>=2,<3`.
- `pytest.ini` — `testpaths = tests`, `pythonpath = backend .`.
- `frontend/` — Contains only an empty `.gitkeep` file (0 bytes).
- `sample_data/generate_sample_dump.py` — Synthetic generator (parameterized `main(output_dir: Path = DEMO_DIR)`).
- `sample_data/demo_case/` — Gitignored pre-generated synthetic fixtures: `FakeBank_Update.apk` (2935 B), `System_Helper.apk` (2891 B), `dns_logs.csv` (306 B), `filesystem_meta.json` (367 B), `logcat.txt` (416 B), `sms_calls.db` (12288 B).
- `sample_data/real_apks/` — Gitignored (explicitly listed in `.gitignore`) real open-source F-Droid APKs verified against official `https://f-droid.org/repo/index-v2.json` (which itself matched `entry.json` SHA-256 `6fb4a8ad167e4279d4aba41fb09e58db11fe513c77b00680b68f6d061a2032ff`). Never installed or executed.
- `tests/` — `conftest.py`, `test_apks.py`, `test_cases.py`, `test_provenance.py`, `test_timeline.py`.

### Existing API Endpoints (15 total)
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

### Real APK Analyzer Results vs. F-Droid Index Metadata
All 3 real APKs used the normal binary parser (`fallback=no`, `warnings=[]`). Package name, permission count, and signer certificate SHA-256 matched F-Droid's official `index-v2.json`. Independent verification with `aapt2` and `apksigner` is **not yet run** because those tools are not installed (awaiting user approval before installing).

- **`com.dosse.speedtest_9.apk` (LibreSpeed):** `package=com.dosse.speedtest`, `permissions=1`, `cert_sha256=['525e13734a78adb326d9bfd007ce2c1d995dac8d4950082ce16960fa31909122']`, `domains=['librespeed.org']`, `risk_score=10`, `warnings=[]`, `fallback=no`.
- **`org.billthefarmer.currency_158.apk` (Currency):** `package=org.billthefarmer.currency`, `permissions=2`, `cert_sha256=['37f8db7b7ec9e6666c75994198d97fca7d25ae9e4cf32cd8032cf552b0de12d5']`, `domains=['3.bg', 'billthefarmer.github.io', 'c.id', 'd.uf', 'github.com', 'jp.ex', 'k4.lc', 'o.gb', 'rnl.rc', 'www.ecb.europa.eu', 'www.ecb.int', 'www.gesmes.org', 'www.gnu.org', 'x.wa']`, `risk_score=10`, `warnings=[]`, `fallback=no`. Note: short 2-letter-TLD entries such as `rnl.rc` (`res/BR.png`), `d.uf`/`o.gb` (`res/Gd.png`), and `c.id`/`x.wa` (`res/tk.png`) are noise from scanning binary PNG files under `res/` as text.
- **`com.trianguloy.urlchecker_47.apk` (URLCheck):** `package=com.trianguloy.urlchecker`, `permissions=1`, `cert_sha256=['93d79b1e72d5a6b0bc6811b9bc0a83181c3510d58c11571140ff3f8a63f22174']`, `domains=[... ClearURLs rules, intent-filter hosts, and URL utility references ...]`, `risk_score=10`, `warnings=[]`, `fallback=no`. (Full domain list printed in pytest output below.)

## Test Results (Actual Output)

### `.venv/bin/pytest -v -ra -s`
Exit code: `0` (`21 passed in 0.73s`)

```text
============================= test session starts ==============================
platform darwin -- Python 3.14.2, pytest-9.2.0, pluggy-1.7.0 -- /Users/shivamshankar/Documents/SEM_3/PROJECT/phoneee/.venv/bin/python
cachedir: .pytest_cache
rootdir: /Users/shivamshankar/Documents/SEM_3/PROJECT/phoneee
configfile: pytest.ini
testpaths: tests
plugins: anyio-4.16.0
collecting ... collected 21 items

tests/test_apks.py::test_generated_apk_analysis /private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/sms_calls.db
/private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/dns_logs.csv
/private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/logcat.txt
/private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/filesystem_meta.json
/private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/FakeBank_Update.apk
/private/var/folders/nc/j5lrb3mn0_sdn3hn8vq01wch0000gn/T/pytest-of-shivamshankar/pytest-6/sample-dump0/System_Helper.apk
Synthetic FakeBank Update: warnings=['MANIFEST_TEXT_XML_FALLBACK']
Synthetic System Helper: warnings=['MANIFEST_TEXT_XML_FALLBACK']
PASSED
tests/test_apks.py::test_truncated_apk_is_reported Synthetic truncated APK: INVALID_OR_UNREADABLE_APK_ZIP
PASSED
tests/test_apks.py::test_manifest_addresses_are_scanned PASSED
tests/test_apks.py::test_real_apk_analysis[com.dosse.speedtest_9.apk] com.dosse.speedtest_9.apk: analyzed; fallback=no; package=com.dosse.speedtest; permissions=1; cert_sha256=['525e13734a78adb326d9bfd007ce2c1d995dac8d4950082ce16960fa31909122']; domains=['librespeed.org']; risk_score=10; warnings=[]
PASSED
tests/test_apks.py::test_real_apk_analysis[com.trianguloy.urlchecker_47.apk] com.trianguloy.urlchecker_47.apk: analyzed; fallback=no; package=com.trianguloy.urlchecker; permissions=1; cert_sha256=['93d79b1e72d5a6b0bc6811b9bc0a83181c3510d58c11571140ff3f8a63f22174']; domains=['13unshorten.me', '80000hours.org', '9gag.com', 'academic.oup.com', 'accounts.firefox.com', 'adform.net', 'admitad.com', 'agata88.com', 'aktualne.cz', 'alabout.com', 'allegro.pl', 'allrecipes.com', 'anonym.to', 'anshorten.me', 'app.adjust.com', 'apple.com', 'apt.izzysoft.de', 'argos.co.uk', 'artefact.com', 'autoplus.fr', 'awin1.com', 'awstrack.me', 'backcountry.com', 'bahn.de', 'bestbuy.com', 'bigfishgames.com', 'bilibili.com', 'billiger.de', 'bit.ly', 'bloculus.com', 'boredpanda.com', 'button.like.co', 'cafepedagogique.net', 'cc.loginfra.com', 'ccbill.com', 'cell.com', 'ceneo.pl', 'change.org', 'cnbc.com', 'curseforge.com', 'dailycodingproblem.com', 'deeplearning.ai', 'deviantart.com', 'diepresse.com', 'digidip.net', 'disq.us', 'docs.clearurls.xyz', 'dpbolvw.net', 'e.com', 'eddrit.com', 'effiliation.com', 'eonline.com', 'epicgames.com', 'etsy.com', 'europe1.fr', 'exactag.com', 'f-droid.org', 'faei.cz', 'farside.link', 'fiverr.com', 'flexlinkspro.com', 'forbes.com', 'gamespot.com', 'gate.sc', 'getpocket.com', 'giphy.com', 'github.com', 'gle.com', 'gog.com', 'goodreads.com', 'govdelivery.com', 'healio.com', 'hlserve.com', 'href.li', 'hs.fi', 'humblebundle.com', 'i.redd.it', 'i.reddit.com', 'idealo-partner.com', 'idealo.de', 'imdb.com', 'imgsrc.ru', 'instagram.com', 'iprima.cz', 'kahoot.it', 'l.go', 'like.co', 'linksynergy.com', 'live.bilibili.com', 'm.bilibili.com', 'm.instagram.com', 'm.youtube.com', 'magento.com', 'mailpanion.com', 'mailtrack.io', 'marketscreener.com', 'medium.com', 'meetup.com', 'messenger.com', 'metro.co.uk', 'mobile.twitter.com', 'mobile.x.com', 'moosejaw.com', 'mozaws.net', 'mozgcp.net', 'mozilla.org', 'mozillazine.org', 'mysku.ru', 'net-parade.it', 'netflix.com', 'newsletter.lidl.com', 'newyorker.com', 'nitter.net', 'nordwolle.com', 'norml.org', 'nova.cz', 'novinky.cz', 'nypost.com', 'nytimes.com', 'office-partner.de', 'old.reddit.com', 'onet.pl', 'ozon.ru', 'pantip.com', 'partner-ads.com', 'pic.twitter.com', 'pic.x.com', 'preview.redd.it', 'prvnizpravy.cz', 'raw.githubusercontent.com', 're.com', 'readdc.com', 'realtor.com', 'reddit.com', 'redfin.com', 'respekt.cz', 'reuters.com', 'roblox.com', 'rules2.clearurls.xyz', 'rutracker.org', 'seznamzpravy.cz', 'shutterstock.com', 'site.com', 'site2.com', 'site3.com', 'skimresources.com', 'smartredirect.de', 'snapchat.com', 'song.link', 'space.bilibili.com', 'spotify.com', 'srvtrck.com', 'support.mozilla.org', 'swp.de', 't.umblr.com', 'taobao.com', 'tb.cn', 'tchibo.de', 'telekom.de', 'teletrader.com', 'theguardian.com', 'thetimes.co.uk', 'thunderbird.net', 'tiktok.com', 'tmall.com', 'tokopedia.com', 'tradedoubler.com', 'triangularapps.blogspot.com', 'trianguloy.github.io', 'twitter.com', 'u81ic.se', 'unshorten.me', 'viglink.com', 'virustotal.com', 'vitamix.com', 'vk.com', 'vm.tiktok.com', 'walmart.com', 'webgains.com', 'wikipedia.org', 'wired.com', 'wkorea.com', 'woot.com', 'wps.com', 'www.instagram.com', 'www.medium.com', 'www.reddit.com', 'www.tiktok.com', 'www.twitter.com', 'www.virustotal.com', 'www.wikipedia.org', 'www.x.com', 'www.youtube.com', 'x.com', 'xiaohongshu.com', 'yewtu.be', 'yle.fi', 'youku.com', 'youtu.be', 'youtube.com', 'z.gn', 'zillow.com', 'zoho.com']; risk_score=10; warnings=[]
PASSED
tests/test_apks.py::test_real_apk_analysis[org.billthefarmer.currency_158.apk] org.billthefarmer.currency_158.apk: analyzed; fallback=no; package=org.billthefarmer.currency; permissions=2; cert_sha256=['37f8db7b7ec9e6666c75994198d97fca7d25ae9e4cf32cd8032cf552b0de12d5']; domains=['3.bg', 'billthefarmer.github.io', 'c.id', 'd.uf', 'github.com', 'jp.ex', 'k4.lc', 'o.gb', 'rnl.rc', 'www.ecb.europa.eu', 'www.ecb.int', 'www.gesmes.org', 'www.gnu.org', 'x.wa']; risk_score=10; warnings=[]
PASSED
tests/test_cases.py::test_api_title PASSED
tests/test_cases.py::test_upload_and_verification PASSED
tests/test_provenance.py::test_all_derived_results_follow_evidence_integrity[explicit] PASSED
tests/test_provenance.py::test_all_derived_results_follow_evidence_integrity[snapshot] PASSED
tests/test_timeline.py::test_phone_clock_skew[False] PASSED
tests/test_timeline.py::test_phone_clock_skew[True] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[sqlite_carved-SMS-True] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[sqlite_carved-None-False] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[sqlite_carved-dns-False] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[network_log-None-False] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[generic_json-None-False] PASSED
tests/test_timeline.py::test_phone_clock_provenance_policy[browser-None-True] PASSED
tests/test_timeline.py::test_startup_clears_preexisting_external_adjustments PASSED
tests/test_timeline.py::test_source_locator_saved_and_returned PASSED
tests/test_timeline.py::test_source_locator_migration_from_legacy_schema PASSED

============================== 21 passed in 0.73s ==============================
```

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
- **Finish Phase 1:** After user approves installing `openjdk` + `android-commandlinetools` / `build-tools`, cross-check the 3 real APKs' package name, permissions, and signer certificate SHA-256 with `aapt2` and `apksigner`.
- **Phase 2:** Join timeline and APK analysis into an "attack story" (SMS link, install, permission, later OTP). Each step must point to its source file and row (`source_locator`) and be marked `"recorded"` or `"not confirmed"`.
- **Phase 3:** Build a Streamlit UI using the existing endpoints: upload, timeline, APK findings, attack story, and link graph. **No blue or neon colors.**
- **Phase 4:** For each flag show why suspicious, possible innocent reason, and next check. Add PDF report and IOC CSV export.

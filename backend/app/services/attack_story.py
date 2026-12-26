import json
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

from .. import module3_repository, repository, timeline_repository
from ..module3_models import ApkAnalysis, AppFact, AttackStoryReport, StoryStep
from ..schemas import EvidenceFile
from ..timeline_models import SourceType, TimelineEvent, TimelineFilters
from .apk_analyzer import correlation_iocs
from .deobfuscator import extract_network_iocs


OTP_PATTERN = re.compile(r"\b(?:otp|one[- ]time(?: password| passcode)?|verification code|passcode)\b", re.I)
INSTALL_PATTERN = re.compile(r"\binstall(?:ed|ing|er)?\b", re.I)


def effective_utc(event: TimelineEvent) -> str | None:
    return event.adjusted_utc_timestamp_iso or event.utc_timestamp_iso


def effective_ist(event: TimelineEvent) -> str | None:
    return event.adjusted_ist_timestamp_iso or event.ist_timestamp_iso


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def event_domains(event: TimelineEvent) -> set[str]:
    domains: set[str] = set()
    for text in (event.summary, event.target):
        for item in extract_network_iocs(text):
            if item.ioc_type == "domain":
                domains.add(item.value.lower())
            elif item.ioc_type == "url":
                host = urlsplit(item.value).hostname
                if host:
                    domains.add(host.lower())
    return domains


def is_sms_event(event: TimelineEvent) -> bool:
    if event.source_type == SourceType.SMS:
        return True
    if event.source_type != SourceType.SQLITE_CARVED:
        return False
    if event.target.casefold() == "sms":
        return True
    try:
        payload = json.loads(event.raw_payload)
    except json.JSONDecodeError:
        return False
    return isinstance(payload, dict) and str(payload.get("source_table_hint") or "").casefold() == "sms"


def apk_code_domains(analysis: ApkAnalysis) -> set[str]:
    return {item.value.lower() for item in correlation_iocs(analysis) if item.ioc_type == "domain"}


def apk_bundled_domains(analysis: ApkAnalysis) -> set[str]:
    domains: set[str] = set()
    for item in analysis.bundled_iocs:
        if item.ioc_type == "domain":
            domains.add(item.value.lower())
        elif item.ioc_type == "url":
            host = urlsplit(item.value).hostname
            if host:
                domains.add(host.lower())
    for item in analysis.bundled_deobfuscated_iocs:
        if item.ioc_type == "domain":
            domains.add(item.decoded_value.lower())
        elif item.ioc_type == "url":
            host = urlsplit(item.decoded_value).hostname
            if host:
                domains.add(host.lower())
    return domains


def event_status(event: TimelineEvent) -> str:
    return "recovered" if event.source_type == SourceType.SQLITE_CARVED else "recorded"


def event_mentions_hash(event: TimelineEvent, sha256_hash: str) -> bool:
    needle = sha256_hash.casefold()
    return needle in f"{event.summary} {event.target} {event.raw_payload}".casefold()


def step_from_event(
    *,
    stage: str,
    title: str,
    event: TimelineEvent,
    evidence_map: dict[UUID, EvidenceFile],
    details: str,
    matched_domain: str | None = None,
    address_origin: str | None = None,
    matched_package: str | None = None,
    match_basis: str | None = None,
) -> StoryStep:
    evidence = evidence_map.get(event.evidence_file_id)
    return StoryStep(
        order=0,
        stage=stage,
        title=title,
        status=event_status(event),
        timestamp_utc=effective_utc(event),
        timestamp_ist=effective_ist(event),
        source_file=evidence.original_filename if evidence else None,
        source_locator=event.source_locator,
        evidence_file_id=event.evidence_file_id,
        event_id=event.id,
        matched_domain=matched_domain,
        address_origin=address_origin,
        matched_package=matched_package,
        match_basis=match_basis,
        trusted=event.trusted,
        raw_payload=event.raw_payload,
        details=details,
    )


def unconfirmed_step(stage: str, title: str, details: str) -> StoryStep:
    return StoryStep(
        order=0,
        stage=stage,
        title=title,
        status="not confirmed",
        details=details,
    )


def build_story(connection: sqlite3.Connection, case_id: UUID) -> AttackStoryReport:
    evidence_map = {item.id: item for item in repository.list_evidence(connection, case_id)}
    events = timeline_repository.list_events(connection, case_id, TimelineFilters(use_adjusted=True))
    apks = module3_repository.list_apks(connection, case_id)

    apk_code_map = {apk.evidence_file_id: apk_code_domains(apk) for apk in apks}
    apk_bundled_map = {apk.evidence_file_id: apk_bundled_domains(apk) for apk in apks}
    all_code_domains = set().union(*apk_code_map.values()) if apk_code_map else set()
    all_bundled_domains = set().union(*apk_bundled_map.values()) if apk_bundled_map else set()
    apk_by_package = {apk.package_name: apk for apk in apks if apk.package_name}

    # 1. SMS containing a link (prefer code/manifest match, then bundled data match, then any SMS link).
    sms_candidates: list[tuple[TimelineEvent, set[str]]] = []
    for event in events:
        if is_sms_event(event):
            domains = event_domains(event)
            if domains:
                sms_candidates.append((event, domains))

    sms_event = None
    sms_domain = None
    sms_origin = None
    for event, domains in sms_candidates:
        shared_code = sorted(domains & all_code_domains)
        if shared_code:
            sms_event, sms_domain, sms_origin = event, shared_code[0], "code or manifest"
            break
    if sms_event is None:
        for event, domains in sms_candidates:
            shared_bundled = sorted(domains & all_bundled_domains)
            if shared_bundled:
                sms_event, sms_domain, sms_origin = event, shared_bundled[0], "found in bundled data"
                break
    if sms_event is None and sms_candidates:
        sms_event, domains = sms_candidates[0]
        sms_domain = sorted(domains)[0]

    candidate_code_domains = set(all_code_domains)
    if sms_domain and sms_origin != "found in bundled data":
        candidate_code_domains.add(sms_domain)
    candidate_bundled_domains = set(all_bundled_domains)
    if sms_domain and sms_origin == "found in bundled data":
        candidate_bundled_domains.add(sms_domain)

    # 2. DNS lookup matching SMS link or APK address (label bundled-only matches).
    dns_event = None
    dns_domain = None
    dns_origin = None
    for event in events:
        if event.source_type != SourceType.DNS_LOG:
            continue
        domains = event_domains(event)
        shared_code = sorted(domains & candidate_code_domains)
        if shared_code:
            dns_event, dns_domain = event, shared_code[0]
            dns_origin = "code or manifest" if dns_domain in all_code_domains else None
            break
        shared_bundled = sorted(domains & candidate_bundled_domains)
        if shared_bundled and dns_event is None:
            dns_event, dns_domain, dns_origin = event, shared_bundled[0], "found in bundled data"

    # 3. App install record matching an analyzed APK package name (check if hash is also present).
    install_event = None
    install_package = None
    install_match_basis = None
    for event in events:
        if event.source_type not in {SourceType.LOGCAT, SourceType.FILESYSTEM, SourceType.GENERIC_CSV, SourceType.GENERIC_JSON}:
            continue
        haystack = f"{event.event_type} {event.target} {event.summary}"
        if not INSTALL_PATTERN.search(haystack):
            continue
        for package in sorted(apk_by_package):
            if package.casefold() in haystack.casefold():
                install_event, install_package = event, package
                apk_ev = evidence_map.get(apk_by_package[package].evidence_file_id)
                install_match_basis = (
                    "package name and hash"
                    if apk_ev and event_mentions_hash(event, apk_ev.sha256_hash)
                    else "package name only"
                )
                break
        if install_event is not None:
            break

    # 4. App launch record matching the installed package (or any analyzed APK package).
    launch_packages = [install_package] if install_package else sorted(apk_by_package)
    launch_event = None
    launch_package = None
    launch_match_basis = None
    for event in events:
        if event.source_type != SourceType.LOGCAT:
            continue
        haystack = f"{event.event_type} {event.target} {event.summary}"
        if event.event_type != "APP_LAUNCH" and "START" not in event.summary and "Displayed " not in event.summary:
            continue
        for package in launch_packages:
            if package and package.casefold() in haystack.casefold():
                launch_event, launch_package = event, package
                apk_ev = evidence_map.get(apk_by_package[package].evidence_file_id)
                launch_match_basis = (
                    "package name and hash"
                    if apk_ev and event_mentions_hash(event, apk_ev.sha256_hash)
                    else "package name only"
                )
                break
        if launch_event is not None:
            break

    # 5. Later OTP SMS (live or recovered) occurring at or after earliest anchor event.
    anchor_times = [
        parse_iso(effective_utc(item))
        for item in (install_event, launch_event, sms_event)
        if item is not None and effective_utc(item) is not None
    ]
    anchor_time = min(anchor_times) if anchor_times else None
    otp_event = None
    for event in events:
        if not is_sms_event(event) or event == sms_event:
            continue
        if not OTP_PATTERN.search(event.summary):
            continue
        event_time = parse_iso(effective_utc(event))
        if anchor_time is None or (event_time is not None and event_time >= anchor_time):
            otp_event = event
            break

    # 6. Recorded outbound network transfer (never inferred from static strings or DNS alone).
    transfer_event = None
    transfer_domain = None
    transfer_origin = None
    for event in events:
        if event.source_type != SourceType.NETWORK_LOG:
            continue
        domains = event_domains(event)
        shared_code = sorted(domains & candidate_code_domains)
        if shared_code:
            transfer_event, transfer_domain = event, shared_code[0]
            transfer_origin = "code or manifest" if transfer_domain in all_code_domains else None
            break
        shared_bundled = sorted(domains & candidate_bundled_domains)
        if shared_bundled and transfer_event is None:
            transfer_event, transfer_domain, transfer_origin = event, shared_bundled[0], "found in bundled data"

    # Collect timed/event steps and sort recorded/recovered steps chronologically.
    observed_steps: list[StoryStep] = []
    unconfirmed_steps: list[StoryStep] = []

    if sms_event is not None:
        origin_note = f" ({sms_origin})" if sms_origin else ""
        observed_steps.append(step_from_event(
            stage="sms_link",
            title="SMS containing address found",
            event=sms_event,
            evidence_map=evidence_map,
            matched_domain=sms_domain,
            address_origin=sms_origin,
            details=f"Message contains address reference for {sms_domain}{origin_note}.",
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "sms_link", "SMS containing address",
            "No recorded or recovered SMS contains a link or domain address.",
        ))

    if dns_event is not None:
        origin_note = f" ({dns_origin})" if dns_origin else ""
        observed_steps.append(step_from_event(
            stage="dns_lookup",
            title="DNS lookup matching recorded address",
            event=dns_event,
            evidence_map=evidence_map,
            matched_domain=dns_domain,
            address_origin=dns_origin,
            details=(
                f"DNS log records a query for {dns_domain}{origin_note}. "
                "A DNS query alone does not confirm data was sent."
            ),
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "dns_lookup", "DNS lookup matching recorded address",
            "No DNS query matching an SMS link or APK address was recorded.",
        ))

    if install_event is not None:
        observed_steps.append(step_from_event(
            stage="app_install",
            title="Package install record",
            event=install_event,
            evidence_map=evidence_map,
            matched_package=install_package,
            match_basis=install_match_basis,
            details=f"Log records installation activity for {install_package} (matched by {install_match_basis}).",
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "app_install", "Package install record",
            "No recorded install event matches an analyzed APK package name.",
        ))

    if launch_event is not None:
        observed_steps.append(step_from_event(
            stage="app_launch",
            title="App launch record",
            event=launch_event,
            evidence_map=evidence_map,
            matched_package=launch_package,
            match_basis=launch_match_basis,
            details=f"Log records launch activity for {launch_package} (matched by {launch_match_basis}).",
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "app_launch", "App launch record",
            "No recorded launch event matches an analyzed APK package name.",
        ))

    if otp_event is not None:
        recovered_note = " Recovered from deleted SQLite space." if otp_event.source_type == SourceType.SQLITE_CARVED else ""
        observed_steps.append(step_from_event(
            stage="later_otp",
            title="Later OTP message",
            event=otp_event,
            evidence_map=evidence_map,
            details=f"Message matching OTP keywords appears after earlier step(s).{recovered_note}",
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "later_otp", "Later OTP message",
            "No live or recovered OTP SMS was found after the earlier recorded step(s).",
        ))

    if transfer_event is not None:
        origin_note = f" ({transfer_origin})" if transfer_origin else ""
        observed_steps.append(step_from_event(
            stage="data_transmission",
            title="Network log record for matching address",
            event=transfer_event,
            evidence_map=evidence_map,
            matched_domain=transfer_domain,
            address_origin=transfer_origin,
            details=(
                f"Network log records an entry referencing {transfer_domain}{origin_note}. "
                "Check the original record to verify direction and bytes."
            ),
        ))
    else:
        unconfirmed_steps.append(unconfirmed_step(
            "data_transmission", "Data transmission to matching address",
            "No network log records data being sent to a matching address. Static APK addresses and DNS queries do not confirm transmission.",
        ))

    stage_rank = {
        "sms_link": 0, "app_install": 1, "dns_lookup": 2,
        "app_launch": 3, "later_otp": 4, "data_transmission": 5,
    }
    observed_steps.sort(
        key=lambda step: (
            parse_iso(step.timestamp_utc) is None,
            parse_iso(step.timestamp_utc) or datetime.max,
            stage_rank.get(step.stage, 99),
        )
    )
    unconfirmed_steps.sort(key=lambda step: stage_rank.get(step.stage, 99))
    steps = [step.model_copy(update={"order": idx}) for idx, step in enumerate(observed_steps + unconfirmed_steps, start=1)]

    # Build separate static app facts section (not timeline steps).
    seen_event_domains = {
        domain for domain in (sms_domain, dns_domain, transfer_domain) if domain
    }
    app_facts: list[AppFact] = []
    for apk in apks:
        code_hits = sorted(apk_code_map[apk.evidence_file_id] & seen_event_domains)
        bundled_hits = sorted(
            (apk_bundled_map[apk.evidence_file_id] & seen_event_domains) - set(code_hits)
        )
        matched_by_pkg = apk.package_name in {install_package, launch_package}
        if not (matched_by_pkg or code_hits or bundled_hits):
            continue
        basis = None
        if matched_by_pkg:
            if (apk.package_name == install_package and install_match_basis == "package name and hash") or (
                apk.package_name == launch_package and launch_match_basis == "package name and hash"
            ):
                basis = "package name and hash"
            else:
                basis = "package name only"
        apk_evidence = evidence_map.get(apk.evidence_file_id)
        perm_text = ", ".join(apk.permissions) if apk.permissions else "none declared"
        extra = ""
        if bundled_hits:
            extra = f" Also found in bundled data: {', '.join(bundled_hits)} (adds no risk by itself)."
        app_facts.append(AppFact(
            evidence_file_id=apk.evidence_file_id,
            source_file=apk_evidence.original_filename if apk_evidence else None,
            source_locator="AndroidManifest.xml",
            package_name=apk.package_name,
            app_name=apk.app_name,
            permissions=list(apk.permissions),
            high_risk_permissions=list(apk.high_risk_permissions),
            risk_score=apk.risk_score,
            matched_domains=code_hits,
            bundled_matched_domains=bundled_hits,
            match_basis=basis,
            trusted=apk.trusted,
            details=(
                f"Declared permissions: {perm_text}. "
                "Declared permissions do not confirm they were granted or used at runtime."
                + extra
            ),
        ))

    matched_packages = sorted({step.matched_package for step in steps if step.matched_package})
    matched_domains = sorted({
        step.matched_domain for step in steps
        if step.matched_domain and step.address_origin != "found in bundled data"
    })
    bundled_matched_domains = sorted({
        step.matched_domain for step in steps
        if step.matched_domain and step.address_origin == "found in bundled data"
    })
    trust_checks = [
        step.trusted for step in steps if step.status in {"recorded", "recovered"} and step.trusted is not None
    ] + [fact.trusted for fact in app_facts]
    report_trusted = all(trust_checks) if trust_checks else True

    return AttackStoryReport(
        case_id=case_id,
        trusted=report_trusted,
        matched_packages=matched_packages,
        matched_domains=matched_domains,
        bundled_matched_domains=bundled_matched_domains,
        steps=steps,
        app_facts=app_facts,
        notes=[
            "Timeline events are sorted chronologically. Static app facts (such as declared permissions) are listed separately.",
            "Recovered messages came from deleted SQLite space and are labelled 'recovered'.",
            "Bundled-data addresses add no risk by themselves, but are shown when they also appear in SMS or DNS records.",
            "Static APK addresses, manifest permissions, and DNS lookups do not confirm that data was sent.",
        ],
    )

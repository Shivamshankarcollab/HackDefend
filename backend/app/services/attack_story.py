import json
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

from .. import module3_repository, repository, timeline_repository
from ..module3_models import ApkAnalysis, AttackStoryReport, StoryStep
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


def step_from_event(
    *,
    order: int,
    stage: str,
    title: str,
    event: TimelineEvent,
    evidence_map: dict[UUID, EvidenceFile],
    details: str,
    matched_domain: str | None = None,
    matched_package: str | None = None,
) -> StoryStep:
    evidence = evidence_map.get(event.evidence_file_id)
    return StoryStep(
        order=order,
        stage=stage,
        title=title,
        status="recorded",
        timestamp_utc=effective_utc(event),
        timestamp_ist=effective_ist(event),
        source_file=evidence.original_filename if evidence else None,
        source_locator=event.source_locator,
        evidence_file_id=event.evidence_file_id,
        event_id=event.id,
        matched_domain=matched_domain,
        matched_package=matched_package,
        trusted=event.trusted,
        details=details,
    )


def unconfirmed_step(order: int, stage: str, title: str, details: str) -> StoryStep:
    return StoryStep(
        order=order,
        stage=stage,
        title=title,
        status="not confirmed",
        details=details,
    )


def build_story(connection: sqlite3.Connection, case_id: UUID) -> AttackStoryReport:
    evidence_map = {item.id: item for item in repository.list_evidence(connection, case_id)}
    events = timeline_repository.list_events(connection, case_id, TimelineFilters(use_adjusted=True))
    apks = module3_repository.list_apks(connection, case_id)

    apk_domains_map = {apk.evidence_file_id: apk_code_domains(apk) for apk in apks}
    all_apk_domains = set().union(*apk_domains_map.values()) if apk_domains_map else set()
    apk_by_package = {apk.package_name: apk for apk in apks if apk.package_name}

    # 1. SMS containing a link (prefer one whose domain appears in APK code/manifest).
    sms_candidates: list[tuple[TimelineEvent, set[str]]] = []
    for event in events:
        if is_sms_event(event):
            domains = event_domains(event)
            if domains:
                sms_candidates.append((event, domains))

    sms_event = None
    sms_domain = None
    for event, domains in sms_candidates:
        shared = sorted(domains & all_apk_domains)
        if shared:
            sms_event, sms_domain = event, shared[0]
            break
    if sms_event is None and sms_candidates:
        sms_event, domains = sms_candidates[0]
        sms_domain = sorted(domains)[0]

    candidate_domains = set(all_apk_domains)
    if sms_domain:
        candidate_domains.add(sms_domain)

    # 2. DNS lookup matching SMS link domain or APK code/manifest domain.
    dns_event = None
    dns_domain = None
    for event in events:
        if event.source_type != SourceType.DNS_LOG:
            continue
        domains = event_domains(event)
        shared = sorted(domains & candidate_domains)
        if shared:
            dns_event, dns_domain = event, shared[0]
            break

    # 3. App install record matching an analyzed APK package name.
    install_event = None
    install_package = None
    for event in events:
        if event.source_type not in {SourceType.LOGCAT, SourceType.FILESYSTEM, SourceType.GENERIC_CSV, SourceType.GENERIC_JSON}:
            continue
        haystack = f"{event.event_type} {event.target} {event.summary}"
        if not INSTALL_PATTERN.search(haystack):
            continue
        for package in sorted(apk_by_package):
            if package.casefold() in haystack.casefold():
                install_event, install_package = event, package
                break
        if install_event is not None:
            break

    # 4. App launch record matching the installed package (or any analyzed APK package).
    launch_packages = [install_package] if install_package else sorted(apk_by_package)
    launch_event = None
    launch_package = None
    for event in events:
        if event.source_type != SourceType.LOGCAT:
            continue
        haystack = f"{event.event_type} {event.target} {event.summary}"
        if event.event_type != "APP_LAUNCH" and "START" not in event.summary and "Displayed " not in event.summary:
            continue
        for package in launch_packages:
            if package and package.casefold() in haystack.casefold():
                launch_event, launch_package = event, package
                break
        if launch_event is not None:
            break

    # 5. Select the correlated APK for the permission step.
    selected_apk = None
    if install_package and install_package in apk_by_package:
        selected_apk = apk_by_package[install_package]
    elif launch_package and launch_package in apk_by_package:
        selected_apk = apk_by_package[launch_package]
    elif sms_domain or dns_domain:
        target_domains = {d for d in (sms_domain, dns_domain) if d}
        matching_apks = [apk for apk in apks if apk_domains_map[apk.evidence_file_id] & target_domains]
        if matching_apks:
            selected_apk = max(matching_apks, key=lambda item: item.risk_score)
    elif apks:
        selected_apk = max(apks, key=lambda item: (bool(item.high_risk_permissions), item.risk_score))

    # 6. Later OTP SMS (live or recovered) occurring at or after anchor event.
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

    # 7. Recorded outbound network transfer (never inferred from static strings or DNS alone).
    transfer_event = None
    transfer_domain = None
    for event in events:
        if event.source_type != SourceType.NETWORK_LOG:
            continue
        domains = event_domains(event)
        shared = sorted(domains & candidate_domains)
        if shared:
            transfer_event, transfer_domain = event, shared[0]
            break

    steps: list[StoryStep] = []
    if sms_event is not None:
        steps.append(step_from_event(
            order=1,
            stage="sms_link",
            title="SMS containing address found",
            event=sms_event,
            evidence_map=evidence_map,
            matched_domain=sms_domain,
            details=f"Recorded message contains address reference for {sms_domain}.",
        ))
    else:
        steps.append(unconfirmed_step(
            1, "sms_link", "SMS containing address",
            "No recorded SMS or recovered SMS fragment contains a link or domain address.",
        ))

    if dns_event is not None:
        steps.append(step_from_event(
            order=2,
            stage="dns_lookup",
            title="DNS lookup matching recorded address",
            event=dns_event,
            evidence_map=evidence_map,
            matched_domain=dns_domain,
            details=f"DNS log records a query for {dns_domain}. A DNS query alone does not confirm data was sent.",
        ))
    else:
        steps.append(unconfirmed_step(
            2, "dns_lookup", "DNS lookup matching recorded address",
            "No DNS query matching the SMS link or APK code/manifest addresses was recorded.",
        ))

    if install_event is not None:
        steps.append(step_from_event(
            order=3,
            stage="app_install",
            title="Package install record",
            event=install_event,
            evidence_map=evidence_map,
            matched_package=install_package,
            details=f"Log records installation activity for package {install_package}.",
        ))
    else:
        steps.append(unconfirmed_step(
            3, "app_install", "Package install record",
            "No recorded install event matches an analyzed APK package name.",
        ))

    if launch_event is not None:
        steps.append(step_from_event(
            order=4,
            stage="app_launch",
            title="App launch record",
            event=launch_event,
            evidence_map=evidence_map,
            matched_package=launch_package,
            details=f"Log records launch activity for package {launch_package}.",
        ))
    else:
        steps.append(unconfirmed_step(
            4, "app_launch", "App launch record",
            "No recorded launch event matches an analyzed APK package name.",
        ))

    if selected_apk is not None:
        apk_evidence = evidence_map.get(selected_apk.evidence_file_id)
        perm_summary = ", ".join(selected_apk.permissions) if selected_apk.permissions else "none declared"
        steps.append(StoryStep(
            order=5,
            stage="apk_permissions",
            title="APK declared permissions",
            status="recorded",
            source_file=apk_evidence.original_filename if apk_evidence else None,
            source_locator="AndroidManifest.xml",
            evidence_file_id=selected_apk.evidence_file_id,
            matched_package=selected_apk.package_name,
            matched_domain=sms_domain if sms_domain in apk_domains_map[selected_apk.evidence_file_id] else None,
            trusted=selected_apk.trusted,
            details=(
                f"Static analysis of {selected_apk.package_name or 'APK'} shows declared permissions: "
                f"{perm_summary}. Declared permissions do not confirm runtime grant or use."
            ),
        ))
    else:
        steps.append(unconfirmed_step(
            5, "apk_permissions", "APK declared permissions",
            "No analyzed APK is available in this case to inspect declared permissions.",
        ))

    if otp_event is not None:
        recovered_note = " (recovered from deleted SQLite space)" if otp_event.source_type == SourceType.SQLITE_CARVED else ""
        steps.append(step_from_event(
            order=6,
            stage="later_otp",
            title="Later OTP message recorded",
            event=otp_event,
            evidence_map=evidence_map,
            details=f"Message matching OTP keywords appears after earlier step(s){recovered_note}.",
        ))
    else:
        steps.append(unconfirmed_step(
            6, "later_otp", "Later OTP message",
            "No live or recovered OTP SMS was found after the earlier recorded step(s).",
        ))

    if transfer_event is not None:
        steps.append(step_from_event(
            order=7,
            stage="data_transmission",
            title="Network log record for matching address",
            event=transfer_event,
            evidence_map=evidence_map,
            matched_domain=transfer_domain,
            details=f"Network log records an entry referencing {transfer_domain}. Inspect raw payload to verify direction and bytes.",
        ))
    else:
        steps.append(unconfirmed_step(
            7, "data_transmission", "Data transmission to matching address",
            "No network log records data being sent to a matching address. Static APK addresses and DNS queries do not confirm transmission.",
        ))

    matched_packages = sorted({
        step.matched_package for step in steps if step.matched_package
    })
    matched_domains = sorted({
        step.matched_domain for step in steps if step.matched_domain
    })
    recorded_trust = [step.trusted for step in steps if step.status == "recorded" and step.trusted is not None]
    report_trusted = all(recorded_trust) if recorded_trust else True
    return AttackStoryReport(
        case_id=case_id,
        trusted=report_trusted,
        matched_packages=matched_packages,
        matched_domains=matched_domains,
        steps=steps,
        notes=[
            "Each step cites its source evidence file and source_locator when recorded.",
            "Static APK addresses, manifest permissions, and DNS lookups do not confirm that data was sent.",
            "Bundled data and rule-list addresses in APKs are excluded from correlation.",
        ],
    )

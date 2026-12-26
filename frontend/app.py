"""HackDefend Streamlit interface using the existing FastAPI backend."""

import html
import json
import math
import os
from typing import Any

import httpx
import streamlit as st


DEFAULT_API_URL = os.environ.get("HACKDEFEND_API_URL", "http://127.0.0.1:8000").rstrip("/")

PALETTE = {
    "bg": "#F6F2EA",
    "surface": "#FFFCF7",
    "border": "#D5CBB9",
    "text": "#26231E",
    "muted": "#5C5449",
    "accent": "#7A4E2D",
    "recorded_fg": "#3B5F47",
    "recorded_bg": "#EAF1EC",
    "recovered_fg": "#8A5A19",
    "recovered_bg": "#F7EFE1",
    "unconfirmed_fg": "#5F574D",
    "unconfirmed_bg": "#ECE8E1",
    "untrusted_fg": "#8E2E26",
    "untrusted_bg": "#F6E8E6",
}

st.set_page_config(
    page_title="HackDefend",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    f"""
    <style>
    .stApp {{
        background-color: {PALETTE["bg"]};
        color: {PALETTE["text"]};
    }}
    .hd-card {{
        background: {PALETTE["surface"]};
        border: 1px solid {PALETTE["border"]};
        border-radius: 8px;
        padding: 14px 16px;
        margin-bottom: 10px;
    }}
    .hd-badge {{
        display: inline-block;
        padding: 2px 9px;
        border-radius: 4px;
        font-size: 0.78rem;
        font-weight: 600;
        letter-spacing: 0.02em;
        margin-right: 6px;
        border: 1px solid currentColor;
    }}
    .hd-recorded {{ color: {PALETTE["recorded_fg"]}; background: {PALETTE["recorded_bg"]}; }}
    .hd-recovered {{ color: {PALETTE["recovered_fg"]}; background: {PALETTE["recovered_bg"]}; }}
    .hd-unconfirmed {{ color: {PALETTE["unconfirmed_fg"]}; background: {PALETTE["unconfirmed_bg"]}; }}
    .hd-untrusted {{ color: {PALETTE["untrusted_fg"]}; background: {PALETTE["untrusted_bg"]}; }}
    .hd-muted {{ color: {PALETTE["muted"]}; font-size: 0.9rem; }}
    .hd-note {{
        background: {PALETTE["recovered_bg"]};
        border-left: 4px solid {PALETTE["accent"]};
        padding: 10px 14px;
        border-radius: 4px;
        margin: 8px 0 14px 0;
        color: {PALETTE["text"]};
    }}
    div[data-testid="stButton"] button[kind="primary"] {{
        background-color: {PALETTE["accent"]};
        border-color: {PALETTE["accent"]};
        color: #FFFCF7;
    }}
    div[data-testid="stButton"] button[kind="primary"]:hover {{
        background-color: #633E22;
        border-color: #633E22;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)


def api_request(
    method: str,
    path: str,
    *,
    api_url: str,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    files: list[tuple[str, tuple[str, bytes, str]]] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[bool, Any]:
    url = f"{api_url.rstrip('/')}{path}"
    try:
        with httpx.Client(timeout=60.0) as client:
            response = client.request(method, url, params=params, json=json_body, files=files, headers=headers)
    except httpx.HTTPError as exc:
        return False, f"Could not reach the backend at {api_url}: {exc}"
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        return False, f"Backend returned {response.status_code}: {detail}"
    if not response.content:
        return True, None
    return True, response.json()


def badge_html(label: str, kind: str) -> str:
    return f'<span class="hd-badge hd-{kind}">{html.escape(label)}</span>'


def trust_badge(trusted: bool | None) -> str:
    if trusted is True:
        return badge_html("Trusted", "recorded")
    if trusted is False:
        return badge_html("Untrusted (integrity check failed)", "untrusted")
    return ""


def status_badge(status: str) -> str:
    if status == "recorded":
        return badge_html("Recorded", "recorded")
    if status == "recovered":
        return badge_html("Recovered from deleted data", "recovered")
    return badge_html("Not confirmed", "unconfirmed")


def format_raw_payload(raw_payload: str | None) -> str:
    if not raw_payload:
        return "No original record attached to this item."
    try:
        return json.dumps(json.loads(raw_payload), indent=2, ensure_ascii=False)
    except ValueError:
        return raw_payload


def render_link_graph_svg(report: dict[str, Any]) -> str:
    nodes = report.get("nodes", [])
    links = report.get("links", [])
    width, height = 760, 380
    cx, cy = width / 2, height / 2
    radius = min(width, height) * 0.34 if len(nodes) > 1 else 0
    positions: dict[str, tuple[float, float]] = {}
    for index, node in enumerate(nodes):
        angle = (2 * math.pi * index / max(len(nodes), 1)) - math.pi / 2
        positions[node["evidence_file_id"]] = (
            cx + radius * math.cos(angle),
            cy + radius * math.sin(angle),
        )

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" '
        f'style="background:{PALETTE["surface"]};border:1px solid {PALETTE["border"]};border-radius:8px;">'
    ]
    for link in links:
        x1, y1 = positions.get(link["source"], (cx, cy))
        x2, y2 = positions.get(link["target"], (cx, cy))
        stroke = PALETTE["recorded_fg"] if link["trusted"] else PALETTE["untrusted_fg"]
        dash = "" if link["trusted"] else 'stroke-dasharray="6,4"'
        reasons = []
        if link["shared_cert_sha256"]:
            reasons.append("shared cert")
        if link["shared_iocs"]:
            reasons.append(f"{len(link['shared_iocs'])} shared address(es)")
        if link["shared_permission_profiles"]:
            reasons.append("shared permissions")
        if not link["trusted"]:
            reasons.append("UNTRUSTED")
        label = html.escape(" · ".join(reasons))
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 - 8
        parts.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="2.5" {dash}/>')
        parts.append(
            f'<text x="{mx:.1f}" y="{my:.1f}" text-anchor="middle" font-size="11" '
            f'fill="{PALETTE["text"]}">{label}</text>'
        )

    for node in nodes:
        x, y = positions[node["evidence_file_id"]]
        trusted = node["trusted"]
        fill = PALETTE["recorded_bg"] if trusted else PALETTE["untrusted_bg"]
        stroke = PALETTE["accent"] if trusted else PALETTE["untrusted_fg"]
        name = html.escape(node.get("app_name") or node.get("package_name") or "Unknown app")
        pkg = html.escape(node.get("package_name") or "")
        state = "Trusted" if trusted else "Untrusted"
        sub = html.escape(f"Risk {node['risk_score']}/100 · {state}")
        parts.append(
            f'<rect x="{x - 108:.1f}" y="{y - 34:.1f}" width="216" height="68" rx="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
        )
        parts.append(f'<text x="{x:.1f}" y="{y - 10:.1f}" text-anchor="middle" font-size="13" font-weight="600" fill="{PALETTE["text"]}">{name}</text>')
        parts.append(f'<text x="{x:.1f}" y="{y + 8:.1f}" text-anchor="middle" font-size="10.5" fill="{PALETTE["muted"]}">{pkg}</text>')
        parts.append(f'<text x="{x:.1f}" y="{y + 24:.1f}" text-anchor="middle" font-size="10.5" fill="{stroke}">{sub}</text>')
    parts.append("</svg>")
    return "".join(parts)


def render_attack_story_page(api_url: str, case_id: str | None) -> None:
    st.title("Attack Story")
    st.caption("Plain-English sequence joining timeline events, recovered messages, and app analysis. Click any step to view its original record.")
    if not case_id:
        st.info("Create or select a case in 'Create Case & Upload' to view its attack story.")
        return

    ok, story = api_request("GET", f"/api/cases/{case_id}/attack-story", api_url=api_url)
    if not ok:
        st.error(story)
        return

    if not story["trusted"]:
        st.markdown(
            f'<div class="hd-note">{badge_html("Untrusted case evidence", "untrusted")} '
            "One or more files referenced below failed an integrity check. Review the source files before relying on these results.</div>",
            unsafe_allow_html=True,
        )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Overall trust", "Trusted" if story["trusted"] else "Untrusted")
    c2.metric("Recorded / recovered", sum(1 for s in story["steps"] if s["status"] != "not confirmed"))
    c3.metric("Not confirmed", sum(1 for s in story["steps"] if s["status"] == "not confirmed"))
    c4.metric("Matched packages", len(story["matched_packages"]))

    st.subheader("Timeline sequence (sorted by time)")
    for step in story["steps"]:
        time_label = step.get("timestamp_utc") or "No timestamp"
        source_label = (
            f"{step['source_file']} ({step['source_locator']})"
            if step.get("source_file") and step.get("source_locator")
            else step.get("source_file") or "No source file"
        )
        trust_word = (
            " | UNTRUSTED" if step.get("trusted") is False
            else " | Trusted" if step.get("trusted") is True
            else ""
        )
        header = (
            f"Step {step['order']} · {step['title']} — {step['status'].upper()}{trust_word} "
            f"· {time_label}"
        )
        with st.expander(header, expanded=(step["order"] == 1 and step["status"] != "not confirmed")):
            badges = status_badge(step["status"]) + trust_badge(step.get("trusted"))
            if step.get("address_origin") == "found in bundled data":
                badges += badge_html("Found in bundled data (adds no risk by itself)", "unconfirmed")
            elif step.get("address_origin") == "code or manifest":
                badges += badge_html("Found in code or manifest", "recorded")
            if step.get("match_basis"):
                badges += badge_html(f"Matched by: {step['match_basis']}", "recovered" if step["match_basis"] == "package name only" else "recorded")
            st.markdown(badges, unsafe_allow_html=True)
            st.write(step["details"])
            st.markdown(
                f"<div class='hd-muted'><strong>Source:</strong> {html.escape(source_label)}"
                + (f" &nbsp;|&nbsp; <strong>IST:</strong> {html.escape(step['timestamp_ist'])}" if step.get("timestamp_ist") else "")
                + "</div>",
                unsafe_allow_html=True,
            )
            if step.get("raw_payload"):
                st.caption("Original record")
                st.code(format_raw_payload(step["raw_payload"]), language="json")
            elif step["status"] == "not confirmed":
                st.caption("No supporting record was found in the uploaded evidence.")

    st.subheader("App facts (separate from timeline events)")
    if not story.get("app_facts"):
        st.write("No analyzed app matched the timeline yet. Upload APKs and run APK analysis first.")
    for fact in story.get("app_facts", []):
        st.markdown('<div class="hd-card">', unsafe_allow_html=True)
        fact_badges = trust_badge(fact["trusted"])
        if fact.get("match_basis"):
            fact_badges += badge_html(
                f"Match: {fact['match_basis']}",
                "recorded" if fact["match_basis"] == "package name and hash" else "recovered",
            )
        st.markdown(
            f"<strong>{html.escape(fact.get('app_name') or fact.get('package_name') or 'Unknown app')}</strong> "
            f"<span class='hd-muted'>({html.escape(fact.get('package_name') or 'no package name')})</span><br/>"
            f"{fact_badges}",
            unsafe_allow_html=True,
        )
        st.write(fact["details"])
        st.markdown(
            f"<span class='hd-muted'><strong>Source:</strong> {html.escape(fact.get('source_file') or '')} "
            f"({html.escape(fact.get('source_locator') or '')}) &nbsp;|&nbsp; "
            f"<strong>Risk score:</strong> {fact['risk_score']}/100</span>",
            unsafe_allow_html=True,
        )
        if fact.get("matched_domains"):
            st.write("Addresses in code or manifest matching timeline:", ", ".join(fact["matched_domains"]))
        if fact.get("bundled_matched_domains"):
            st.write("Found in bundled data matching timeline (adds no risk by itself):", ", ".join(fact["bundled_matched_domains"]))
        st.markdown("</div>", unsafe_allow_html=True)

    st.subheader("How to read these results")
    for note in story.get("notes", []):
        st.markdown(f"- {note}")


def render_case_upload_page(api_url: str, case_id: str | None) -> str | None:
    st.title("Create Case & Upload Evidence")
    st.caption("Start a case, upload evidence files, check file hashes, and run timeline, recovery, and APK analysis.")

    with st.expander("Create a new case", expanded=(case_id is None)):
        with st.form("create_case_form"):
            name = st.text_input("Case name", placeholder="Demo phone investigation")
            investigator = st.text_input("Investigator name", placeholder="Your name")
            description = st.text_area("Notes (optional)")
            submitted = st.form_submit_button("Create case", type="primary")
        if submitted:
            if not name.strip() or not investigator.strip():
                st.warning("Case name and investigator name are required.")
            else:
                ok, created = api_request(
                    "POST", "/api/cases", api_url=api_url,
                    json_body={"name": name.strip(), "investigator_name": investigator.strip(), "description": description},
                )
                if ok:
                    st.session_state["selected_case_id"] = created["id"]
                    st.success(f"Created case {created['name']} ({created['id']}).")
                    st.rerun()
                else:
                    st.error(created)

    if not case_id:
        return case_id

    st.subheader("Upload evidence files")
    actor = st.text_input("Operator name for the audit log (optional)", value="")
    uploads = st.file_uploader(
        "Choose SQLite DB, CSV, JSON/JSONL, logcat, or APK files",
        accept_multiple_files=True,
    )
    if st.button("Upload selected files", type="primary", disabled=not uploads):
        files = [("files", (item.name, item.getvalue(), item.type or "application/octet-stream")) for item in uploads]
        headers = {"X-Actor": actor.strip()} if actor.strip() else None
        ok, result = api_request("POST", f"/api/cases/{case_id}/upload", api_url=api_url, files=files, headers=headers)
        if ok:
            st.success(f"Uploaded {len(result)} file(s).")
            st.rerun()
        else:
            st.error(result)

    st.subheader("Run analysis steps")
    col1, col2, col3, col4 = st.columns(4)
    fallback_year = col1.number_input("Logcat fallback year", min_value=1970, max_value=2100, value=2025, step=1)
    naive_tz = col2.text_input("Timezone for naive timestamps", value="UTC")
    headers = {"X-Actor": actor.strip()} if actor.strip() else None
    if col1.button("Parse timeline"):
        ok, res = api_request(
            "POST", f"/api/cases/{case_id}/parse-timeline", api_url=api_url,
            json_body={"fallback_year": int(fallback_year), "naive_timezone": naive_tz.strip() or "UTC"},
            headers=headers,
        )
        if ok:
            files = res.get("files", [])
            apk_only = bool(files) and all(
                item.get("filename", "").lower().endswith(".apk") and item.get("status") == "SKIPPED"
                for item in files
            )
            if apk_only:
                st.info("This case contains only APK files. APKs have no timeline records. Use 'Analyze APKs' instead.")
            else:
                st.success(f"Parsed {res['parsed_events']} events ({res['anomalies']} flags).")
        else:
            st.error(res)
    if col2.button("Recover deleted SQLite rows"):
        ok, res = api_request("POST", f"/api/cases/{case_id}/carve-deleted", api_url=api_url, headers=headers)
        if ok:
            st.success(f"Recovered {res['recovered_count']} item(s); added {res['timeline_events_added']} timeline event(s).")
        else:
            st.error(res)
    if col3.button("Analyze APKs"):
        ok, res = api_request("POST", f"/api/cases/{case_id}/analyze-apks", api_url=api_url, headers=headers)
        if ok:
            st.success(f"Analyzed {res['analyzed_count']} APK(s).")
        else:
            st.error(res)
    if col4.button("Verify file hashes"):
        ok, res = api_request("POST", f"/api/cases/{case_id}/verify-integrity", api_url=api_url, headers=headers)
        if ok:
            if res["tampered_files"]:
                st.error(f"Integrity failed: {res['tampered_files']} untrusted file(s), {res['verified_files']} verified.")
            else:
                st.success(f"All {res['verified_files']} file(s) match their original SHA-256 hash.")
        else:
            st.error(res)

    with st.expander("Clock skew adjustment (applies to phone-clock sources only)"):
        with st.form("skew_form"):
            offset = st.number_input("Offset in seconds (for example -300 moves phone time 5 minutes earlier)", value=0, step=60)
            note = st.text_input("Reason / anchor note", value="Compared against server log")
            skew_actor = st.text_input("Updated by", value=actor or "Investigator")
            save_skew = st.form_submit_button("Apply clock skew")
        if save_skew:
            ok, res = api_request(
                "POST", f"/api/cases/{case_id}/clock-skew", api_url=api_url,
                json_body={"clock_skew_offset_seconds": int(offset), "anchor_note": note, "actor": skew_actor},
            )
            if ok:
                st.success(f"Updated clock skew ({res['adjusted_events']} phone-clock events adjusted).")
            else:
                st.error(res)

    st.subheader("Uploaded evidence")
    ok, evidence = api_request("GET", f"/api/cases/{case_id}/evidence", api_url=api_url)
    if ok and evidence:
        for item in evidence:
            trusted = item["integrity_status"] == "VERIFIED"
            st.markdown(
                f'<div class="hd-card"><strong>{html.escape(item["original_filename"])}</strong> '
                f'{trust_badge(trusted)}<br/>'
                f'<span class="hd-muted">Type: {html.escape(item["file_type"])} · '
                f'Size: {item["file_size_bytes"]} bytes · '
                f'SHA-256: <code>{item["sha256_hash"]}</code></span></div>',
                unsafe_allow_html=True,
            )
    elif ok:
        st.write("No files uploaded yet.")
    else:
        st.error(evidence)

    with st.expander("Audit log"):
        ok, logs = api_request("GET", f"/api/cases/{case_id}/audit-logs", api_url=api_url)
        if ok:
            st.dataframe(logs, use_container_width=True)
        else:
            st.error(logs)
    return case_id


def render_timeline_page(api_url: str, case_id: str | None) -> None:
    st.title("Timeline")
    st.caption("Chronological events from all parsed evidence, showing UTC, IST, source row/line, and trust status.")
    if not case_id:
        st.info("Create or select a case first.")
        return

    c1, c2, c3, c4 = st.columns([2, 2, 1, 1])
    source_options = ["all", "sms", "call_log", "browser", "logcat", "dns_log", "network_log", "filesystem", "sqlite_carved", "generic_csv", "generic_json"]
    source_type = c1.selectbox("Source type", source_options)
    search = c2.text_input("Search text")
    anomaly_only = c3.checkbox("Flagged only")
    use_adjusted = c4.checkbox("Use adjusted time", value=True)

    params: dict[str, Any] = {"anomaly_only": anomaly_only, "use_adjusted": use_adjusted}
    if source_type != "all":
        params["source_type"] = source_type
    if search.strip():
        params["search"] = search.strip()

    ok, events = api_request("GET", f"/api/cases/{case_id}/timeline", api_url=api_url, params=params)
    ok_ev, evidence_list = api_request("GET", f"/api/cases/{case_id}/evidence", api_url=api_url)
    ev_names = {item["id"]: item["original_filename"] for item in evidence_list} if ok_ev else {}
    if not ok:
        st.error(events)
        return

    ok_an, anomalies = api_request("GET", f"/api/cases/{case_id}/time-anomalies", api_url=api_url)
    if ok_an and not anomalies["trusted"]:
        st.markdown(
            f'<div class="hd-note">{badge_html("Untrusted", "untrusted")} '
            f"{anomalies['untrusted_events']} event(s) come from files that failed integrity verification.</div>",
            unsafe_allow_html=True,
        )

    st.write(f"Showing **{len(events)}** event(s).")
    for event in events:
        status = "recovered" if event["source_type"] == "sqlite_carved" else "recorded"
        shown_time = (
            (event["adjusted_utc_timestamp_iso"] or event["utc_timestamp_iso"])
            if use_adjusted else event["utc_timestamp_iso"]
        ) or "No timestamp"
        src_name = ev_names.get(event["evidence_file_id"], event["evidence_file_id"])
        trust_word = "Trusted" if event["trusted"] else "UNTRUSTED"
        flags_text = f" · Flags: {', '.join(event['anomaly_flags'])}" if event["anomaly_flags"] else ""
        label = f"{shown_time} · {event['source_type']} · {status.upper()} · {trust_word} · {src_name} ({event.get('source_locator') or 'unknown'})"
        with st.expander(label):
            st.markdown(status_badge(status) + trust_badge(event["trusted"]), unsafe_allow_html=True)
            st.write(event["summary"])
            st.markdown(
                f"<div class='hd-muted'><strong>Source:</strong> {html.escape(src_name)} "
                f"({html.escape(event.get('source_locator') or 'unknown')}) · "
                f"<strong>Format:</strong> {html.escape(event['detected_format'])}{html.escape(flags_text)}<br/>"
                f"<strong>UTC:</strong> {html.escape(str(event.get('utc_timestamp_iso')))} · "
                f"<strong>IST:</strong> {html.escape(str(event.get('ist_timestamp_iso')))}</div>",
                unsafe_allow_html=True,
            )
            if event.get("adjusted_utc_timestamp_iso"):
                st.markdown(
                    f"<div class='hd-muted'><strong>Adjusted UTC:</strong> {html.escape(event['adjusted_utc_timestamp_iso'])} · "
                    f"<strong>Adjusted IST:</strong> {html.escape(event['adjusted_ist_timestamp_iso'])}</div>",
                    unsafe_allow_html=True,
                )
            st.caption("Original record")
            st.code(format_raw_payload(event["raw_payload"]), language="json")


def render_apk_findings_page(api_url: str, case_id: str | None) -> None:
    st.title("APK Findings")
    st.caption("Static inspection results. Addresses listed here were found inside the APK files; they do not confirm a server was contacted.")
    if not case_id:
        st.info("Create or select a case first.")
        return

    ok, apks = api_request("GET", f"/api/cases/{case_id}/apks", api_url=api_url)
    if not ok:
        st.error(apks)
        return
    if not apks:
        st.write("No APK analysis results yet. Upload APK files and click 'Analyze APKs'.")
        return

    for apk in apks:
        title = apk.get("app_name") or apk.get("package_name") or "Unknown APK"
        with st.expander(f"{title} — Risk score {apk['risk_score']}/100 · {'Trusted' if apk['trusted'] else 'UNTRUSTED'}", expanded=True):
            st.markdown(trust_badge(apk["trusted"]), unsafe_allow_html=True)
            c1, c2, c3 = st.columns(3)
            c1.write(f"**Package:** `{apk.get('package_name') or 'unknown'}`")
            c2.write(f"**Permissions:** {len(apk['permissions'])}")
            c3.write(f"**Risk score:** {apk['risk_score']}/100")
            if apk.get("cert_sha256"):
                st.write(f"**Certificate SHA-256:** `{apk['cert_sha256']}`")
            if apk.get("warnings"):
                st.warning("Parser warnings: " + ", ".join(apk["warnings"]))

            st.markdown("**Risk score breakdown**")
            if apk["risk_breakdown"]:
                for reason in apk["risk_breakdown"]:
                    st.write(f"- {reason['reason']} (+{reason['points']})")
            else:
                st.write("- No static risk rules triggered.")

            st.markdown("**Declared permissions**")
            st.write(", ".join(apk["permissions"]) if apk["permissions"] else "None declared.")

            st.markdown("**Addresses found in code or manifest** (used for risk score and links)")
            code_rows = [
                {"type": i["ioc_type"], "address": i["value"], "source_file": i.get("source_file"), "encoding": "plain"}
                for i in apk["extracted_iocs"]
            ] + [
                {"type": i["ioc_type"], "address": i["decoded_value"], "source_file": i.get("source_file"), "encoding": i["encoding_type"]}
                for i in apk["deobfuscated_iocs"]
            ]
            if code_rows:
                st.dataframe(code_rows, use_container_width=True)
            else:
                st.write("None found in code or manifest.")

            st.markdown("**Addresses found in bundled data or rule lists** (adds no risk and creates no links)")
            bundled_rows = [
                {"type": i["ioc_type"], "address": i["value"], "source_file": i.get("source_file"), "encoding": "plain"}
                for i in apk.get("bundled_iocs", [])
            ] + [
                {"type": i["ioc_type"], "address": i["decoded_value"], "source_file": i.get("source_file"), "encoding": i["encoding_type"]}
                for i in apk.get("bundled_deobfuscated_iocs", [])
            ]
            if bundled_rows:
                st.dataframe(bundled_rows, use_container_width=True)
            else:
                st.write("None found in bundled data.")


def render_link_graph_page(api_url: str, case_id: str | None) -> None:
    st.title("Link Graph")
    st.caption("Shared certificates, shared code/manifest addresses, and shared permission profiles between analyzed APKs. Shared traits require corroboration before assigning ownership.")
    if not case_id:
        st.info("Create or select a case first.")
        return

    ok, report = api_request("GET", f"/api/cases/{case_id}/apk-attribution", api_url=api_url)
    if not ok:
        st.error(report)
        return
    if not report["nodes"]:
        st.write("No analyzed APKs in this case yet.")
        return

    st.markdown(render_link_graph_svg(report), unsafe_allow_html=True)

    st.subheader("Links found")
    node_names = {
        node["evidence_file_id"]: node.get("app_name") or node.get("package_name") or node["evidence_file_id"]
        for node in report["nodes"]
    }
    if not report["links"]:
        st.write("No links were found between the analyzed APKs.")
    for link in report["links"]:
        st.markdown('<div class="hd-card">', unsafe_allow_html=True)
        st.markdown(
            f"<strong>{html.escape(node_names.get(link['source'], link['source']))}</strong> "
            f"&harr; <strong>{html.escape(node_names.get(link['target'], link['target']))}</strong> "
            f"{trust_badge(link['trusted'])}",
            unsafe_allow_html=True,
        )
        if link["shared_cert_sha256"]:
            st.write("Shared certificate SHA-256:", ", ".join(link["shared_cert_sha256"]))
        if link["shared_iocs"]:
            st.write("Shared addresses found in code or manifest:", ", ".join(i["value"] for i in link["shared_iocs"]))
        if link["shared_permission_profiles"]:
            st.write("Shared permission profiles:", "; ".join(" + ".join(p) for p in link["shared_permission_profiles"]))
        st.markdown("</div>", unsafe_allow_html=True)


def main() -> None:
    st.sidebar.title("HackDefend")
    st.sidebar.caption("Mobile evidence review")
    api_url = st.sidebar.text_input("Backend API URL", value=DEFAULT_API_URL).strip() or DEFAULT_API_URL

    ok, cases = api_request("GET", "/api/cases", api_url=api_url)
    selected_case_id: str | None = st.session_state.get("selected_case_id")
    if ok and cases:
        options = {f"{c['name']} ({c['id'][:8]})": c["id"] for c in cases}
        labels = list(options.keys())
        default_index = 0
        if selected_case_id:
            for idx, label in enumerate(labels):
                if options[label] == selected_case_id:
                    default_index = idx
                    break
        chosen_label = st.sidebar.selectbox("Active case", labels, index=default_index)
        selected_case_id = options[chosen_label]
        st.session_state["selected_case_id"] = selected_case_id
    elif ok:
        selected_case_id = None
        st.sidebar.write("No cases yet.")
    else:
        st.sidebar.error(cases)

    page = st.sidebar.radio(
        "Navigate",
        ["Attack Story", "Create Case & Upload", "Timeline", "APK Findings", "Link Graph"],
        index=0,
    )

    if page == "Attack Story":
        render_attack_story_page(api_url, selected_case_id)
    elif page == "Create Case & Upload":
        render_case_upload_page(api_url, selected_case_id)
    elif page == "Timeline":
        render_timeline_page(api_url, selected_case_id)
    elif page == "APK Findings":
        render_apk_findings_page(api_url, selected_case_id)
    elif page == "Link Graph":
        render_link_graph_page(api_url, selected_case_id)


if __name__ == "__main__":
    main()

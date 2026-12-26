import hashlib
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid5
from zipfile import BadZipFile, ZipFile, ZipInfo

from androguard.core.apk import APK
from androguard.core.axml import ARSCParser, AXMLPrinter
from androguard.core.dex import DEX
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from defusedxml.ElementTree import fromstring
from loguru import logger as third_party_logger

from ..database import utc_now
from ..module3_models import (
    ApkAnalysis,
    AttributionCluster,
    AttributionLink,
    AttributionNode,
    AttributionReport,
    Certificate,
    DecodedIndicator,
    ExportedComponent,
    Indicator,
    RiskReason,
)
from ..schemas import EvidenceFile
from .deobfuscator import decode_iocs, extract_network_iocs, host_indicator
from .evidence_snapshot import ArtifactError


LOGGER = logging.getLogger(__name__)
third_party_logger.disable("androguard")
ANDROID = "{http://schemas.android.com/apk/res/android}"
DEX_NAME = re.compile(r"classes[0-9]*\.dex")
ASCII = re.compile(rb"[\x20-\x7e]{5,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
WATCH_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.provider.Telephony.SMS_RECEIVED",
    "android.provider.Telephony.SMS_DELIVER",
    "android.accessibilityservice.AccessibilityService",
}
PERMISSION_PROFILES = (
    (("READ_SMS", "RECEIVE_SMS", "INTERNET"), 25),
    (("READ_SMS", "INTERNET", "RECEIVE_BOOT_COMPLETED"), 22),
    (("BIND_ACCESSIBILITY_SERVICE",), 25),
    (("REQUEST_INSTALL_PACKAGES",), 15),
    (("SYSTEM_ALERT_WINDOW",), 15),
)
MEMBER_LIMIT = 32 * 1024 * 1024
TOTAL_LIMIT = 96 * 1024 * 1024
SIGNATURE_ARCHIVE_LIMIT = 256 * 1024 * 1024
MANIFEST_IDENTIFIER_ATTRS = frozenset({
    "package", "name", "targetActivity", "parentActivityName", "backupAgent",
    "manageSpaceActivity", "process", "taskAffinity", "sharedUserId",
    "permission", "readPermission", "writePermission", "authorities",
    "mimeType", "pathPattern", "pathPrefix", "path", "scheme",
    "appComponentFactory", "zygotePreloadName", "dataExtractionRules",
    "fullBackupContent", "networkSecurityConfig", "configChanges",
    "resource", "label", "description", "roundIcon", "icon", "theme",
    "requiredAccountType", "foregroundServiceType",
})
MANIFEST_VERSION_ATTRS = frozenset({
    "versionName", "versionCode", "compileSdkVersion",
    "compileSdkVersionCodename", "platformBuildVersionName",
    "platformBuildVersionCode",
})
BINARY_MEDIA_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".avif", ".heic", ".heif",
    ".mp3", ".wav", ".ogg", ".m4a", ".aac", ".flac", ".mid", ".midi",
    ".mp4", ".webm", ".mkv", ".avi", ".mov", ".3gp",
    ".ttf", ".otf", ".woff", ".woff2",
    ".so", ".jar", ".zip", ".gz", ".bz2", ".xz", ".7z", ".pdf",
    ".db", ".sqlite", ".sqlite3",
})


def is_text_xml(raw: bytes) -> bool:
    return raw.lstrip().startswith(b"<") or raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"))


def parsed_xml(raw: bytes):
    if is_text_xml(raw):
        return fromstring(raw)
    return AXMLPrinter(raw).get_xml_obj()


def integer(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 16 if value.startswith("0x") else 10)
    except ValueError:
        return None


def component_metadata(app, package: str | None, min_sdk: int | None, target_sdk: int | None):
    exported = []
    protected_permissions = set()
    sensitive_actions = set()
    for kind in COMPONENTS:
        for element in app.findall(kind):
            name = element.get(ANDROID + "name")
            if not name:
                continue
            if package and name.startswith("."):
                name = package + name
            elif package and "." not in name:
                name = f"{package}.{name}"
            permissions = {
                value for attribute in ("permission", "readPermission", "writePermission")
                if (value := element.get(ANDROID + attribute))
            }
            if not element.get(ANDROID + "permission") and app.get(ANDROID + "permission"):
                permissions.add(app.get(ANDROID + "permission"))
            protected_permissions.update(permissions)
            filters = element.findall("intent-filter")
            actions = {
                action.get(ANDROID + "name")
                for intent_filter in filters for action in intent_filter.findall("action")
                if action.get(ANDROID + "name")
            }
            sensitive_actions.update(actions & WATCH_ACTIONS)
            explicit = element.get(ANDROID + "exported")
            if explicit is not None:
                export_basis = "explicit" if explicit.lower() in {"true", "1"} else None
            elif kind == "provider":
                export_basis = "legacy_provider" if (target_sdk or min_sdk or 1) <= 16 else None
            else:
                export_basis = "intent_filter" if filters and (target_sdk or min_sdk or 1) < 31 else None
            if export_basis:
                enabled = all(
                    node.get(ANDROID + "enabled", "true").lower() not in {"false", "0"}
                    for node in (app, element)
                )
                exported.append(ExportedComponent(
                    kind=kind, name=name, enabled=enabled, export_basis=export_basis,
                    permissions=sorted(permissions), intent_actions=sorted(actions),
                    suspicious_actions=sorted(actions & WATCH_ACTIONS),
                ))
    return exported, protected_permissions, sensitive_actions


def file_strings(raw: bytes, name: str, warnings: set[str]) -> Iterator[str]:
    if DEX_NAME.fullmatch(name):
        if raw.startswith(b"dex\n"):
            try:
                yield from DEX(raw).get_strings()
                return
            except Exception:
                LOGGER.debug("DEX parsing failed for %s", name, exc_info=True)
        warnings.add(f"DEX_STRING_SCAN_FALLBACK:{name}")
    elif name == "resources.arsc":
        try:
            for package in ARSCParser(raw).get_resolved_strings().values():
                for locale in package.values():
                    yield from (value for value in locale.values() if isinstance(value, str))
        except Exception:
            warnings.add("RESOURCE_TABLE_STRING_SCAN_FALLBACK")
    elif name.endswith(".xml"):
        try:
            xml = parsed_xml(raw)
            if xml is not None:
                for element in xml.iter():
                    if element.text:
                        yield element.text
                    yield from element.attrib.values()
        except Exception:
            warnings.add(f"XML_STRING_SCAN_FALLBACK:{name}")
    for pattern, encoding in ((ASCII, "ascii"), (UTF16, "utf-16-le")):
        for match in pattern.finditer(raw):
            yield match[0].decode(encoding)
    if not DEX_NAME.fullmatch(name) and (name.startswith("assets/") or name.endswith(".xml")):
        try:
            yield from raw.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            pass


def extract_certificates(path: Path, warnings: set[str]) -> list[Certificate]:
    if path.stat().st_size > SIGNATURE_ARCHIVE_LIMIT:
        warnings.add("ARCHIVE_TOO_LARGE_FOR_SIGNATURE_PARSER")
        return []
    certificates = {}
    try:
        apk = APK(str(path), skip_analysis=True)
        for suffix in ("v31", "v3", "v2"):
            try:
                if not getattr(apk, "is_signed_" + suffix)():
                    continue
                keys = set(getattr(apk, "get_public_keys_der_" + suffix)())
                for raw in getattr(apk, "get_certificates_der_" + suffix)():
                    cert = x509.load_der_x509_certificate(raw)
                    if cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) in keys:
                        certificates[raw] = cert
            except Exception:
                warnings.add(f"SIGNING_CERTIFICATE_PARSE_FAILED:{suffix}")
        for name in apk.get_signature_names():
            try:
                raw = apk.get_certificate_der(name)
                if raw:
                    certificates[raw] = x509.load_der_x509_certificate(raw)
                else:
                    warnings.add(f"SIGNING_CERTIFICATE_PARSE_FAILED:{name}")
            except Exception:
                warnings.add(f"SIGNING_CERTIFICATE_PARSE_FAILED:{name}")
    except Exception:
        LOGGER.debug("APK signature parser failed", exc_info=True)
        warnings.add("SIGNING_CERTIFICATE_PARSE_FAILED")
    return [
        Certificate(sha256=hashlib.sha256(raw).hexdigest(), issuer=cert.issuer.rfc4514_string(),
                    subject=cert.subject.rfc4514_string())
        for raw, cert in certificates.items()
    ]


def with_source(item: Indicator | DecodedIndicator, source_file: str):
    return item.model_copy(update={"source_file": source_file})


def scan_manifest_iocs(manifest, plain: set[Indicator], decoded: set[DecodedIndicator]) -> None:
    source_file = "AndroidManifest.xml"
    for element in manifest.iter():
        if element.text and element.text.strip():
            plain.update(with_source(item, source_file) for item in extract_network_iocs(element.text))
            decoded.update(with_source(item, source_file) for item in decode_iocs(element.text))
        for attr_name, attr_value in element.attrib.items():
            if not attr_value:
                continue
            local_name = attr_name.removeprefix(ANDROID)
            if local_name in MANIFEST_VERSION_ATTRS:
                continue
            candidate = attr_value.removeprefix("*.") if local_name == "host" else attr_value
            if not candidate:
                continue
            decoded.update(with_source(item, source_file) for item in decode_iocs(candidate))
            found = extract_network_iocs(candidate)
            if local_name in MANIFEST_IDENTIFIER_ATTRS:
                plain.update(with_source(item, source_file) for item in found if item.ioc_type in {"url", "ip"})
            else:
                plain.update(with_source(item, source_file) for item in found)


def is_binary_media(name: str) -> bool:
    return Path(name).suffix.lower() in BINARY_MEDIA_SUFFIXES


def monitored_member(info: ZipInfo) -> bool:
    name = info.filename
    if info.is_dir() or is_binary_media(name):
        return False
    return (
        DEX_NAME.fullmatch(name) is not None or name == "resources.arsc"
        or name.startswith(("res/", "assets/"))
    )


def risk_for(
    profiles: list[list[str]], components: list[ExportedComponent],
    actions: set[str], plain: set[Indicator], decoded: set[DecodedIndicator],
) -> list[RiskReason]:
    risk = []
    for permissions, points in PERMISSION_PROFILES:
        if list(permissions) in profiles:
            risk.append(RiskReason(reason="Permission profile: " + " + ".join(permissions), points=points))
    for action in sorted(actions):
        risk.append(RiskReason(reason=f"Sensitive intent action: {action}", points=6))
    if any(item.enabled and item.suspicious_actions for item in components):
        risk.append(RiskReason(reason="Enabled exported component handles a sensitive intent", points=12))
    if plain:
        risk.append(RiskReason(reason="Addresses found in code or manifest", points=10))
    for value in sorted({item.decoded_value for item in decoded}):
        risk.append(RiskReason(reason=f"Encoded address found in code or manifest: {value}", points=25))
    return risk


def analyze_apk(path: Path, evidence: EvidenceFile) -> ApkAnalysis:
    warnings = set()
    plain: set[Indicator] = set()
    decoded: set[DecodedIndicator] = set()
    bundled_plain: set[Indicator] = set()
    bundled_decoded: set[DecodedIndicator] = set()
    label_resources = {}
    try:
        with ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > 50_000 or len({item.filename for item in members}) != len(members):
                raise ArtifactError("INVALID_OR_AMBIGUOUS_ZIP_DIRECTORY")
            for info in members:
                if (
                    info.filename.upper().startswith("META-INF/")
                    and info.file_size > MEMBER_LIMIT
                    and info.filename.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
                ):
                    raise ArtifactError("SIGNATURE_MEMBER_TOO_LARGE")
            try:
                manifest_info = archive.getinfo("AndroidManifest.xml")
                if manifest_info.file_size > 2 * 1024 * 1024:
                    raise ArtifactError("MANIFEST_TOO_LARGE")
                raw_manifest = archive.read(manifest_info)
                if is_text_xml(raw_manifest):
                    warnings.add("MANIFEST_TEXT_XML_FALLBACK")
                manifest = parsed_xml(raw_manifest)
                if manifest is None or manifest.tag != "manifest":
                    raise ArtifactError("INVALID_ANDROID_MANIFEST")
                scan_manifest_iocs(manifest, plain, decoded)
            except ArtifactError:
                raise
            except Exception as exc:
                raise ArtifactError("INVALID_OR_MISSING_ANDROID_MANIFEST") from exc
            read_total = 0
            for entry in sorted(members, key=lambda item: (
                not bool(DEX_NAME.fullmatch(item.filename)), item.filename
            )):
                if not monitored_member(entry):
                    continue
                if entry.file_size > MEMBER_LIMIT or read_total + entry.file_size > TOTAL_LIMIT:
                    warnings.add(f"ZIP_SCAN_LIMIT:{entry.filename}")
                    continue
                try:
                    raw = archive.read(entry)
                except (BadZipFile, RuntimeError, NotImplementedError, OSError):
                    warnings.add(f"ZIP_MEMBER_UNREADABLE:{entry.filename}")
                    continue
                read_total += len(raw)
                target_plain = plain if DEX_NAME.fullmatch(entry.filename) else bundled_plain
                target_decoded = decoded if DEX_NAME.fullmatch(entry.filename) else bundled_decoded
                for value in file_strings(raw, entry.filename, warnings):
                    target_plain.update(with_source(item, entry.filename) for item in extract_network_iocs(value))
                    target_decoded.update(with_source(item, entry.filename) for item in decode_iocs(value))
                if entry.filename == "res/values/strings.xml":
                    try:
                        xml = parsed_xml(raw)
                        label_resources.update({
                            item.get("name"): "".join(item.itertext())
                            for item in xml.findall("string")
                        })
                    except Exception:
                        warnings.add("APP_LABEL_RESOURCE_PARSE_FAILED")
    except (BadZipFile, OSError) as exc:
        raise ArtifactError("INVALID_OR_UNREADABLE_APK_ZIP") from exc

    package = manifest.get("package")
    sdk = manifest.find("uses-sdk")
    min_sdk = integer(sdk.get(ANDROID + "minSdkVersion")) if sdk is not None else None
    target_sdk = integer(sdk.get(ANDROID + "targetSdkVersion")) if sdk is not None else None
    permissions = {
        value for element in manifest if element.tag in {
            "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m", "permission",
        } and (value := element.get(ANDROID + "name"))
    }
    application = manifest.find("application")
    name = application.get(ANDROID + "label") if application is not None else None
    if name and name.startswith("@string/"):
        name = label_resources.get(name.removeprefix("@string/"), name)
    elif name and re.fullmatch(r"@[0-9a-fA-F]{8}", name):
        try:
            if path.stat().st_size <= SIGNATURE_ARCHIVE_LIMIT and not any(
                warning.startswith("ZIP_SCAN_LIMIT:resources.arsc") for warning in warnings
            ):
                name = APK(str(path)).get_app_name() or name
        except Exception:
            warnings.add("APP_LABEL_RESOURCE_PARSE_FAILED")
    if application is None:
        components, used_permissions, actions = [], set(), set()
    else:
        components, used_permissions, actions = component_metadata(application, package, min_sdk, target_sdk)
    android_permissions = {
        value.removeprefix("android.permission.") for value in permissions | used_permissions
        if value.startswith("android.permission.")
    }
    profiles = [list(profile) for profile, _ in PERMISSION_PROFILES if set(profile) <= android_permissions]
    certs = extract_certificates(path, warnings)
    if not certs:
        warnings.add("NO_SIGNER_CERTIFICATE_EXTRACTED")
    cert = certs[0] if certs else None
    risk = risk_for(profiles, components, actions, plain, decoded)
    return ApkAnalysis(
        id=uuid5(evidence.id, "apk-analysis"),
        case_id=evidence.case_id,
        evidence_file_id=evidence.id,
        evidence_integrity_status=evidence.integrity_status,
        package_name=package,
        app_name=name,
        version_name=manifest.get(ANDROID + "versionName"),
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        cert_sha256=cert.sha256 if cert else None,
        cert_issuer=cert.issuer if cert else None,
        cert_subject=cert.subject if cert else None,
        certificates=certs,
        permissions=sorted(permissions),
        high_risk_permissions=profiles,
        exported_components=components,
        extracted_iocs=sorted(plain, key=lambda item: (item.ioc_type, item.value, item.source_file or "")),
        deobfuscated_iocs=sorted(
            decoded, key=lambda item: (item.decoded_value, item.encoding_type, item.encoded_value, item.source_file or "")
        ),
        bundled_iocs=sorted(bundled_plain, key=lambda item: (item.ioc_type, item.value, item.source_file or "")),
        bundled_deobfuscated_iocs=sorted(
            bundled_decoded,
            key=lambda item: (item.decoded_value, item.encoding_type, item.encoded_value, item.source_file or ""),
        ),
        risk_score=min(100, sum(item.points for item in risk)),
        risk_breakdown=risk,
        warnings=sorted(warnings),
        analyzed_at_utc=utc_now(),
    )


def correlation_iocs(analysis: ApkAnalysis) -> set[Indicator]:
    result = set()
    inputs = [(item.ioc_type, item.value) for item in analysis.extracted_iocs]
    inputs.extend((item.ioc_type, item.decoded_value) for item in analysis.deobfuscated_iocs)
    for kind, value in inputs:
        host = urlsplit(value).hostname if kind == "url" else value
        if host and (item := host_indicator(host)):
            result.add(item)
    return result


def attribution(case_id: UUID, analyses: list[ApkAnalysis]) -> AttributionReport:
    analyses = sorted(analyses, key=lambda item: item.evidence_file_id)
    nodes = [
        AttributionNode(
            evidence_file_id=item.evidence_file_id, package_name=item.package_name,
            app_name=item.app_name, risk_score=item.risk_score,
            evidence_integrity_status=item.evidence_integrity_status,
        ) for item in analyses
    ]
    signals = [
        ({cert.sha256 for cert in item.certificates}, correlation_iocs(item),
         {tuple(profile) for profile in item.high_risk_permissions})
        for item in analyses
    ]
    links = []
    trusted_ids = {node.evidence_file_id for node in nodes if node.trusted}
    neighbors: dict[UUID, set[UUID]] = {}
    for left, node in enumerate(nodes):
        source = node.evidence_file_id
        for right in range(left + 1, len(nodes)):
            target = nodes[right].evidence_file_id
            certs, iocs, profiles = [a & b for a, b in zip(signals[left], signals[right])]
            if certs or iocs or profiles:
                links.append(AttributionLink(
                    source=source, target=target, shared_cert_sha256=sorted(certs),
                    shared_iocs=sorted(iocs, key=lambda item: (item.ioc_type, item.value)),
                    shared_permission_profiles=[list(profile) for profile in sorted(profiles)],
                    trusted=source in trusted_ids and target in trusted_ids,
                ))
                neighbors.setdefault(source, set()).add(target)
                neighbors.setdefault(target, set()).add(source)

    clusters = []
    seen: set[UUID] = set()
    for first in sorted(neighbors):
        if first in seen:
            continue
        cluster: set[UUID] = set()
        pending = [first]
        while pending:
            item = pending.pop()
            if item not in cluster:
                cluster.add(item)
                pending.extend(neighbors[item] - cluster)
        seen.update(cluster)
        members = sorted(cluster)
        clusters.append(AttributionCluster(
            id=uuid5(case_id, ":".join(map(str, members))), evidence_file_ids=members,
            trusted=cluster <= trusted_ids,
        ))
    return AttributionReport(case_id=case_id, nodes=nodes, links=links, clusters=clusters)

import json
import sqlite3
from uuid import UUID

from .module3_models import ApkAnalysis, RecoveredArtifact


ARTIFACT_JSON = ("extracted_timestamps", "extracted_iocs")
APK_JSON = (
    "certificates", "permissions", "high_risk_permissions", "exported_components",
    "extracted_iocs", "deobfuscated_iocs", "bundled_iocs", "bundled_deobfuscated_iocs",
    "risk_breakdown", "warnings",
)


def save_recovered(connection: sqlite3.Connection, artifact: RecoveredArtifact) -> None:
    data = artifact.model_dump(mode="json")
    for field in ARTIFACT_JSON:
        data[field] = json.dumps(data[field])
    connection.execute(
        """
        INSERT INTO recovered_artifacts (
            id, case_id, evidence_file_id, source_table_hint, carved_text,
            extracted_timestamps_json, extracted_iocs_json, byte_offset, confidence, recovered_at_utc
        ) VALUES (
            :id, :case_id, :evidence_file_id, :source_table_hint, :carved_text,
            :extracted_timestamps, :extracted_iocs, :byte_offset, :confidence, :recovered_at_utc
        ) ON CONFLICT(id) DO NOTHING
        """,
        data,
    )


def list_recovered(connection: sqlite3.Connection, case_id: UUID) -> list[RecoveredArtifact]:
    rows = connection.execute(
        """
        SELECT recovered_artifacts.*, evidence_files.integrity_status AS evidence_integrity_status
        FROM recovered_artifacts
        JOIN evidence_files ON evidence_files.id = recovered_artifacts.evidence_file_id
        WHERE recovered_artifacts.case_id = ?
        ORDER BY recovered_artifacts.evidence_file_id, byte_offset, recovered_artifacts.id
        """,
        (str(case_id),),
    )
    artifacts = []
    for row in rows:
        data = dict(row)
        for field in ARTIFACT_JSON:
            data[field] = json.loads(data.pop(field + "_json"))
        artifacts.append(RecoveredArtifact.model_validate(data))
    return artifacts


def save_apk(connection: sqlite3.Connection, analysis: ApkAnalysis) -> None:
    data = analysis.model_dump(mode="json")
    for field in APK_JSON:
        data[field] = json.dumps(data[field])
    connection.execute(
        """
        INSERT INTO apk_analyses (
            id, case_id, evidence_file_id, package_name, app_name, version_name,
            min_sdk, target_sdk, cert_sha256, cert_issuer, cert_subject, certificates_json,
            permissions_json, high_risk_permissions_json, exported_components_json,
            extracted_iocs_json, deobfuscated_iocs_json,
            bundled_iocs_json, bundled_deobfuscated_iocs_json,
            risk_score, risk_breakdown_json,
            warnings_json, analyzed_at_utc
        ) VALUES (
            :id, :case_id, :evidence_file_id, :package_name, :app_name, :version_name,
            :min_sdk, :target_sdk, :cert_sha256, :cert_issuer, :cert_subject, :certificates,
            :permissions, :high_risk_permissions, :exported_components,
            :extracted_iocs, :deobfuscated_iocs,
            :bundled_iocs, :bundled_deobfuscated_iocs,
            :risk_score, :risk_breakdown,
            :warnings, :analyzed_at_utc
        ) ON CONFLICT(evidence_file_id) DO UPDATE SET
            package_name = excluded.package_name,
            app_name = excluded.app_name,
            version_name = excluded.version_name,
            min_sdk = excluded.min_sdk,
            target_sdk = excluded.target_sdk,
            cert_sha256 = excluded.cert_sha256,
            cert_issuer = excluded.cert_issuer,
            cert_subject = excluded.cert_subject,
            certificates_json = excluded.certificates_json,
            permissions_json = excluded.permissions_json,
            high_risk_permissions_json = excluded.high_risk_permissions_json,
            exported_components_json = excluded.exported_components_json,
            extracted_iocs_json = excluded.extracted_iocs_json,
            deobfuscated_iocs_json = excluded.deobfuscated_iocs_json,
            bundled_iocs_json = excluded.bundled_iocs_json,
            bundled_deobfuscated_iocs_json = excluded.bundled_deobfuscated_iocs_json,
            risk_score = excluded.risk_score,
            risk_breakdown_json = excluded.risk_breakdown_json,
            warnings_json = excluded.warnings_json,
            analyzed_at_utc = excluded.analyzed_at_utc
        """,
        data,
    )


def list_apks(connection: sqlite3.Connection, case_id: UUID) -> list[ApkAnalysis]:
    rows = connection.execute(
        """
        SELECT apk_analyses.*, evidence_files.integrity_status AS evidence_integrity_status
        FROM apk_analyses
        JOIN evidence_files ON evidence_files.id = apk_analyses.evidence_file_id
        WHERE apk_analyses.case_id = ?
        ORDER BY risk_score DESC, apk_analyses.evidence_file_id
        """,
        (str(case_id),),
    )
    analyses = []
    for row in rows:
        data = dict(row)
        for field in APK_JSON:
            data[field] = json.loads(data.pop(field + "_json"))
        analyses.append(ApkAnalysis.model_validate(data))
    return analyses

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from .schemas import EvidenceTrust


class Indicator(BaseModel, frozen=True):
    ioc_type: Literal["url", "domain", "ip", "phone"]
    value: str
    source_file: str | None = None


class DecodedIndicator(BaseModel, frozen=True):
    encoded_value: str
    encoding_type: Literal["base64", "hex"]
    decoded_value: str
    ioc_type: Literal["url", "domain", "ip", "phone"]
    source_file: str | None = None


class RecoveredTimestamp(BaseModel, frozen=True):
    raw_timestamp: str
    detected_format: Literal["unix_sec", "unix_ms"]
    utc_timestamp_iso: str


class RecoveredArtifact(EvidenceTrust):
    id: UUID
    case_id: UUID
    evidence_file_id: UUID
    source_table_hint: str | None
    carved_text: str
    extracted_timestamps: list[RecoveredTimestamp]
    extracted_iocs: list[Indicator]
    byte_offset: int
    confidence: float
    recovered_at_utc: datetime


class EvidenceAnalysisResult(EvidenceTrust):
    evidence_file_id: UUID
    filename: str
    status: Literal["COMPLETED", "SKIPPED"]
    findings: int = 0
    issue: str | None = None


class CarvingReport(BaseModel):
    case_id: UUID
    recovered_count: int
    timeline_events_added: int
    files: list[EvidenceAnalysisResult]
    recovered_items: list[RecoveredArtifact]


class Certificate(BaseModel, frozen=True):
    sha256: str
    issuer: str
    subject: str


class ExportedComponent(BaseModel):
    kind: Literal["activity", "activity-alias", "service", "receiver", "provider"]
    name: str
    enabled: bool
    export_basis: Literal["explicit", "intent_filter", "legacy_provider"]
    permissions: list[str]
    intent_actions: list[str]
    suspicious_actions: list[str]


class RiskReason(BaseModel):
    reason: str
    points: int


class ApkAnalysis(EvidenceTrust):
    id: UUID
    case_id: UUID
    evidence_file_id: UUID
    package_name: str | None
    app_name: str | None
    version_name: str | None
    min_sdk: int | None
    target_sdk: int | None
    cert_sha256: str | None
    cert_issuer: str | None
    cert_subject: str | None
    certificates: list[Certificate]
    permissions: list[str]
    high_risk_permissions: list[list[str]]
    exported_components: list[ExportedComponent]
    extracted_iocs: list[Indicator]
    deobfuscated_iocs: list[DecodedIndicator]
    bundled_iocs: list[Indicator] = Field(default_factory=list)
    bundled_deobfuscated_iocs: list[DecodedIndicator] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100)
    risk_breakdown: list[RiskReason]
    warnings: list[str]
    analyzed_at_utc: datetime


class AttributionNode(EvidenceTrust):
    evidence_file_id: UUID
    package_name: str | None
    app_name: str | None
    risk_score: int


class AttributionLink(BaseModel):
    source: UUID
    target: UUID
    shared_cert_sha256: list[str]
    shared_iocs: list[Indicator]
    shared_permission_profiles: list[list[str]]
    trusted: bool


class AttributionCluster(BaseModel):
    id: UUID
    evidence_file_ids: list[UUID]
    trusted: bool


class AttributionReport(BaseModel):
    case_id: UUID
    nodes: list[AttributionNode]
    links: list[AttributionLink]
    clusters: list[AttributionCluster]


class ApkAnalysisReport(BaseModel):
    case_id: UUID
    analyzed_count: int
    files: list[EvidenceAnalysisResult]
    analyses: list[ApkAnalysis]
    attribution: AttributionReport


class StoryStep(BaseModel):
    order: int
    stage: Literal[
        "sms_link",
        "dns_lookup",
        "app_install",
        "app_launch",
        "later_otp",
        "data_transmission",
    ]
    title: str
    status: Literal["recorded", "recovered", "not confirmed"]
    timestamp_utc: str | None = None
    timestamp_ist: str | None = None
    source_file: str | None = None
    source_locator: str | None = None
    evidence_file_id: UUID | None = None
    event_id: UUID | None = None
    matched_domain: str | None = None
    address_origin: Literal["code or manifest", "found in bundled data"] | None = None
    matched_package: str | None = None
    match_basis: Literal["package name and hash", "package name only"] | None = None
    trusted: bool | None = None
    raw_payload: str | None = None
    details: str


class AppFact(BaseModel):
    evidence_file_id: UUID
    source_file: str | None = None
    source_locator: str = "AndroidManifest.xml"
    package_name: str | None = None
    app_name: str | None = None
    permissions: list[str] = Field(default_factory=list)
    high_risk_permissions: list[list[str]] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    matched_domains: list[str] = Field(default_factory=list)
    bundled_matched_domains: list[str] = Field(default_factory=list)
    match_basis: Literal["package name and hash", "package name only"] | None = None
    trusted: bool
    details: str


class AttackStoryReport(BaseModel):
    case_id: UUID
    trusted: bool
    matched_packages: list[str]
    matched_domains: list[str]
    bundled_matched_domains: list[str] = Field(default_factory=list)
    steps: list[StoryStep]
    app_facts: list[AppFact] = Field(default_factory=list)
    notes: list[str]

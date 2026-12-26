from datetime import datetime
from enum import StrEnum
from typing import Annotated
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    StrictInt,
    StringConstraints,
    computed_field,
    field_validator,
    model_validator,
)

from .schemas import EvidenceTrust, ShortText
from .services.time_normalizer import Anomaly, TimestampFormat


class SourceType(StrEnum):
    SQLITE_CARVED = "sqlite_carved"
    SMS = "sms"
    CALL_LOG = "call_log"
    BROWSER = "browser"
    LOGCAT = "logcat"
    DNS_LOG = "dns_log"
    NETWORK_LOG = "network_log"
    FILESYSTEM = "filesystem"
    GENERIC_CSV = "generic_csv"
    GENERIC_JSON = "generic_json"


PHONE_CLOCK_SOURCES = frozenset({SourceType.SMS, SourceType.CALL_LOG, SourceType.BROWSER, SourceType.LOGCAT})
PHONE_CLOCK_TABLES = frozenset({"sms", "calls", "history", "urls", "visits"})


def uses_phone_clock(source_type: SourceType | str, table_hint: str | None = None) -> bool:
    if source_type == SourceType.SQLITE_CARVED:
        return table_hint is not None and table_hint.casefold() in PHONE_CLOCK_TABLES
    return source_type in PHONE_CLOCK_SOURCES


class ParseOptions(BaseModel):
    fallback_year: Annotated[int | None, Field(ge=1, le=9999)] = None
    naive_timezone: Annotated[str, Field(min_length=1, max_length=100)] = "UTC"

    @field_validator("naive_timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("Use an IANA timezone such as UTC or Asia/Kolkata") from exc
        return value


class TimelineFilters(BaseModel):
    source_type: SourceType | None = None
    anomaly_only: bool = False
    search: Annotated[str | None, Field(max_length=500)] = None
    start_utc: AwareDatetime | None = None
    end_utc: AwareDatetime | None = None
    use_adjusted: bool = False

    @model_validator(mode="after")
    def validate_range(self) -> "TimelineFilters":
        try:
            # An aware value at the calendar boundary can overflow on UTC conversion.
            for value in (self.start_utc, self.end_utc):
                if value is not None:
                    value.utctimetuple()
            if self.start_utc and self.end_utc and self.start_utc > self.end_utc:
                raise ValueError("start_utc must be at or before end_utc")
        except OverflowError as exc:
            raise ValueError("Time range must be representable in UTC") from exc
        return self


class TimelineEvent(EvidenceTrust):
    id: UUID
    case_id: UUID
    evidence_file_id: UUID
    source_type: SourceType
    event_type: str
    actor: str
    target: str
    summary: str
    raw_timestamp: str | None
    detected_format: TimestampFormat
    utc_timestamp_iso: str | None
    ist_timestamp_iso: str | None
    adjusted_utc_timestamp_iso: str | None
    adjusted_ist_timestamp_iso: str | None
    anomaly_flags: list[Anomaly]
    raw_payload: str
    source_locator: str | None = None


class ArtifactParseResult(EvidenceTrust):
    evidence_file_id: UUID
    filename: str
    status: str
    events: int = 0
    anomalous_events: int = 0
    issue: str | None = None


class TimelineParseReport(BaseModel):
    case_id: UUID
    parsed_events: int
    anomalous_events: int
    anomalies: int
    files: list[ArtifactParseResult]


class ClockSkewRequest(BaseModel):
    clock_skew_offset_seconds: Annotated[StrictInt, Field(ge=-315_537_897_599, le=315_537_897_599)]
    anchor_note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=10_000)]
    actor: ShortText


class ClockSkewResult(BaseModel):
    case_id: UUID
    clock_skew_offset_seconds: int
    anchor_note: str
    updated_by: str
    updated_at_utc: datetime
    adjusted_events: int


class AnomalyReport(BaseModel):
    case_id: UUID
    total_events: int
    anomalous_events: int
    anomalies: int
    by_flag: dict[Anomaly, int]
    by_source: dict[SourceType, int]
    untrusted_events: int

    @computed_field
    @property
    def trusted(self) -> bool:
        return self.untrusted_events == 0

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from decimal import Decimal, DecimalException, localcontext
from enum import StrEnum
from zoneinfo import ZoneInfo


UTC = timezone.utc
IST = ZoneInfo("Asia/Kolkata")
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
NUMERIC = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
LOGCAT_TIMESTAMP = re.compile(
    r"(?P<month>[0-9]{2})-[0-9]{2}[ \t]+[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}"
)
ISO_PREFIX = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ]|$)")


class TimestampFormat(StrEnum):
    UNIX_SEC = "unix_sec"
    UNIX_MS = "unix_ms"
    WEBKIT_US = "webkit_us"
    ISO8601 = "iso8601"
    LOGCAT = "logcat"
    INVALID = "invalid"


class Anomaly(StrEnum):
    DELETED_RECOVERED = "DELETED_RECOVERED"
    FUTURE_TIMESTAMP = "FUTURE_TIMESTAMP"
    TIME_STOMPING = "TIME_STOMPING"
    LOG_GAP_DETECTED = "LOG_GAP_DETECTED"
    AMBIGUOUS_TZ = "AMBIGUOUS_TZ"
    EPOCH_ZERO_OR_INVALID = "EPOCH_ZERO_OR_INVALID"


@dataclass(frozen=True)
class NormalizedTime:
    raw_timestamp: str | None
    detected_format: TimestampFormat
    utc: datetime | None
    anomaly_flags: tuple[Anomaly, ...]

    @property
    def utc_timestamp_iso(self) -> str | None:
        return utc_iso(self.utc) if self.utc is not None else None

    @property
    def ist_timestamp_iso(self) -> str | None:
        return ist_iso(self.utc) if self.utc is not None else None


def utc_iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def ist_iso(value: datetime) -> str:
    return value.astimezone(IST).isoformat(timespec="microseconds")


def iso_views(value: datetime | None) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    return utc_iso(value), ist_iso(value)


def adjusted_views(
    value: datetime | None, offset_seconds: int
) -> tuple[str | None, str | None]:
    if value is None or offset_seconds == 0:
        return None, None
    return iso_views(value + timedelta(seconds=offset_seconds))


def numeric_datetime(value: str, hint: TimestampFormat | None) -> tuple[datetime, TimestampFormat]:
    number = Decimal(value)
    magnitude = number.copy_abs()
    if hint is None:
        if magnitude >= 10**16:
            hint = TimestampFormat.WEBKIT_US
        elif magnitude >= 10**11:
            hint = TimestampFormat.UNIX_MS
        else:
            hint = TimestampFormat.UNIX_SEC

    # Convert without floats and avoid constructing huge integers from corrupt values.
    if magnitude > 10**19:
        raise OverflowError("Timestamp is outside the supported calendar")
    if hint == TimestampFormat.WEBKIT_US:
        return WEBKIT_EPOCH + timedelta(microseconds=int(number)), hint
    scale = 1_000 if hint == TimestampFormat.UNIX_MS else 1_000_000
    with localcontext() as context:
        context.prec = len(number.as_tuple().digits) + 6
        micros = int(number * scale)
    return UNIX_EPOCH + timedelta(microseconds=micros), hint


def assume_timezone(value: datetime, source_timezone: tzinfo) -> datetime:
    local = value.replace(tzinfo=source_timezone, fold=0)
    utc = local.astimezone(UTC)
    if utc.astimezone(source_timezone).replace(tzinfo=None) != value:
        raise ValueError("Local timestamp falls in a daylight-saving gap")
    return utc


def normalize_timestamp(
    raw_timestamp: str | None,
    *,
    fallback_year: int,
    source_timezone: tzinfo = UTC,
    numeric_hint: TimestampFormat | None = None,
) -> NormalizedTime:
    value = raw_timestamp.strip() if raw_timestamp is not None else ""
    detected = TimestampFormat.INVALID
    flags: list[Anomaly] = []
    try:
        if LOGCAT_TIMESTAMP.fullmatch(value):
            detected = TimestampFormat.LOGCAT
            date, clock = value.split()
            timestamp = datetime.fromisoformat(f"{fallback_year:04d}-{date}T{clock}")
        elif NUMERIC.fullmatch(value):
            timestamp, detected = numeric_datetime(value, numeric_hint)
        elif ISO_PREFIX.match(value):
            detected = TimestampFormat.ISO8601
            timestamp = datetime.fromisoformat(value)
        else:
            raise ValueError("Unsupported timestamp format")

        epoch_date = timestamp.date() == UNIX_EPOCH.date()
        if timestamp.utcoffset() is None:
            flags.append(Anomaly.AMBIGUOUS_TZ)
            timestamp = assume_timezone(timestamp, source_timezone)
        else:
            timestamp = timestamp.astimezone(UTC)
        # Check that both required timezone representations are in range.
        timestamp.astimezone(IST)
        if epoch_date or timestamp.date() == UNIX_EPOCH.date() or (
            detected == TimestampFormat.WEBKIT_US and timestamp == WEBKIT_EPOCH
        ):
            flags.append(Anomaly.EPOCH_ZERO_OR_INVALID)
        return NormalizedTime(raw_timestamp, detected, timestamp, tuple(flags))
    except (ValueError, OverflowError, DecimalException):
        flags.append(Anomaly.EPOCH_ZERO_OR_INVALID)
        return NormalizedTime(raw_timestamp, detected, None, tuple(flags))

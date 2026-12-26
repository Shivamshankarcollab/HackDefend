import mmap
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from ..module3_models import Indicator, RecoveredTimestamp
from .deobfuscator import URL
from .time_normalizer import Anomaly, TimestampFormat, normalize_timestamp


MAGIC = b"SQLite format 3\x00"
PAGE_TYPES = {2, 5, 10, 13}
FRAGMENT = re.compile(r"[^\x00-\x1f\x7f-\x9f\udc80-\udcff]{6,}")
PHONE = re.compile(r"(?<![\w/])(?:\+?[0-9][0-9 ().-]{7,20}[0-9])(?![\w/])")
EPOCH = re.compile(r"(?<![\w.+-])(?:[1-9][0-9]{12}|[1-9][0-9]{9})(?![\w.])")
HIGH_CONFIDENCE = 0.85


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    table: str | None
    table_leaf: bool = False


@dataclass(frozen=True)
class Find:
    offset: int
    table: str | None
    text: str
    fields: tuple[str, ...]
    timestamps: tuple[RecoveredTimestamp, ...]
    iocs: tuple[Indicator, ...]
    confidence: float


def unsigned(data: bytes | mmap.mmap, position: int, length: int) -> int:
    return int.from_bytes(data[position:position + length], "big")


class Layout:
    def __init__(self, data: mmap.mmap) -> None:
        encoded_size = unsigned(data, 16, 2)
        self.page_size = 65536 if encoded_size == 1 else encoded_size
        if (
            data[:16] != MAGIC
            or self.page_size not in {2**power for power in range(9, 17)}
            or len(data) < self.page_size
            or len(data) % self.page_size
        ):
            raise ValueError("INVALID_SQLITE_HEADER_OR_PAGE_SIZE")
        self.usable = self.page_size - data[20]
        if self.usable < 480:
            raise ValueError("INVALID_SQLITE_RESERVED_BYTES")
        self.page_count = len(data) // self.page_size
        self.encoding = {2: "utf-16-le", 3: "utf-16-be"}.get(unsigned(data, 56, 4), "utf-8")
        self.data = data

    def page_start(self, page: int) -> int:
        return (page - 1) * self.page_size

    def freelist(self) -> Iterator[Region]:
        trunk = unsigned(self.data, 32, 4)
        seen = set()
        while 1 < trunk <= self.page_count and trunk not in seen:
            seen.add(trunk)
            start = self.page_start(trunk)
            next_trunk = unsigned(self.data, start, 4)
            count = unsigned(self.data, start + 4, 4)
            if count > (self.usable - 8) // 4:
                break
            pointers_end = start + 8 + 4 * count
            for pointer in range(start + 8, pointers_end, 4):
                leaf = unsigned(self.data, pointer, 4)
                if 1 < leaf <= self.page_count and leaf not in seen and leaf != next_trunk:
                    seen.add(leaf)
                    leaf_start = self.page_start(leaf)
                    yield Region(leaf_start, leaf_start + self.usable, None, True)
            yield Region(pointers_end, start + self.usable, None, True)
            trunk = next_trunk

    def btree(self, root: int, table: str, seen: set[int]) -> Iterator[Region]:
        pending = [root]
        while pending:
            page = pending.pop()
            if page in seen or not 1 <= page <= self.page_count:
                continue
            seen.add(page)
            start = self.page_start(page)
            header = start + (100 if page == 1 else 0)
            kind = self.data[header]
            if kind not in PAGE_TYPES:
                continue
            end = start + self.usable
            content = unsigned(self.data, header + 5, 2) or 65536
            interior = kind in {2, 5}
            array_start = header + (12 if interior else 8)
            array_end = array_start + 2 * unsigned(self.data, header + 3, 2)
            if not array_end <= start + content <= end:
                continue
            if interior:
                pending.append(unsigned(self.data, header + 8, 4))
                for pointer in range(array_start, array_end, 2):
                    cell = start + unsigned(self.data, pointer, 2)
                    if start + content <= cell <= end - 4:
                        pending.append(unsigned(self.data, cell, 4))
            yield Region(array_end, start + content, table, kind == 13)
            freeblock = unsigned(self.data, header + 1, 2)
            while start + content <= start + freeblock <= end - 4 and freeblock:
                block = start + freeblock
                next_block = unsigned(self.data, block, 2)
                size = unsigned(self.data, block + 2, 2)
                if size < 4 or block + size > end:
                    break
                yield Region(block + 4, block + size, table, kind == 13)
                if next_block < freeblock + size:
                    break
                freeblock = next_block


def varint(data: bytes, start: int, end: int) -> tuple[int, int]:
    value = 0
    for index in range(min(9, end - start)):
        byte = data[start + index]
        if index == 8:
            return (value << 8) | byte, start + 9
        value = (value << 7) | (byte & 127)
        if byte < 128:
            return value, start + index + 1
    raise ValueError("Incomplete SQLite varint")


def decode_cell(data: bytes, start: int, encoding: str) -> tuple[int, tuple[str, ...], list[str]]:
    length, pointer = varint(data, start, len(data))
    _, payload = varint(data, pointer, len(data))  # Row ID
    end = payload + length
    if length < 6 or end > len(data):
        raise ValueError("Incomplete cell payload")
    header_size, pointer = varint(data, payload, end)
    header_end = payload + header_size
    if not pointer < header_end <= end or header_size > 256:
        raise ValueError("Invalid record header")
    cursor = header_end
    text = []
    timestamps = []
    while pointer < header_end:
        serial, pointer = varint(data, pointer, header_end)
        if serial in {10, 11}:
            raise ValueError("Reserved serial type")
        size = (serial - 12) // 2 if serial >= 12 else (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)[serial]
        if cursor + size > end:
            raise ValueError("Invalid record field size")
        field = data[cursor:cursor + size]
        cursor += size
        if serial >= 13 and serial % 2:
            decoded = field.decode(encoding)
            if not decoded or not all(char.isprintable() or char in "\r\n\t" for char in decoded):
                raise ValueError("Non-text record")
            text.append(decoded)
        elif 1 <= serial <= 6:
            value = str(int.from_bytes(field, "big", signed=True))
            if EPOCH.fullmatch(value):
                timestamps.append(value)
    if cursor != end or not text:
        raise ValueError("Incomplete record")
    return end, tuple(text), timestamps


def indicators(text: str) -> tuple[Indicator, ...]:
    urls = {match[0].rstrip(".,;!)]}") for match in URL.finditer(text)}
    masked = URL.sub(lambda match: " " * len(match[0]), text)
    phones = set()
    for match in PHONE.finditer(masked):
        value = match[0].strip()
        digits = "".join(char for char in value if char.isascii() and char.isdigit())
        if not 10 <= len(digits) <= 15:
            continue
        label = masked[max(0, match.start() - 16):match.start()].lower()
        explicit_phone = re.search(r"(?:phone|tel|number|msisdn)\s*[:=]?\s*$", label)
        explicit_time = re.search(r"(?:time(?:stamp)?|date|epoch)\s*[:=]?\s*$", label)
        if explicit_time:
            continue
        if (
            explicit_phone or value.startswith("+") or not value.isdigit()
            or len(digits) not in {10, 13} or len(digits) == 10 and digits[0] in "23456789"
        ):
            phones.add(value)
    return tuple(
        [Indicator(ioc_type="url", value=url) for url in sorted(urls)]
        + [Indicator(ioc_type="phone", value=phone) for phone in sorted(phones)]
    )


def make_find(
    position: int, table: str | None, fields: tuple[str, ...], numeric: list[str], structured: bool
) -> Find | None:
    text = " | ".join(fields)
    iocs = indicators(text)
    if not iocs and not any(char.isalpha() for char in text):
        return None
    timestamps = []
    phone_digits = {
        "".join(char for char in ioc.value if char.isdigit())
        for ioc in iocs if ioc.ioc_type == "phone"
    }
    for value in dict.fromkeys(numeric + EPOCH.findall(URL.sub(" ", text))):
        if value in phone_digits:
            continue
        detected = "unix_ms" if len(value) == 13 else "unix_sec"
        normalized = normalize_timestamp(value, fallback_year=1970, numeric_hint=TimestampFormat(detected))
        if normalized.utc_timestamp_iso and Anomaly.EPOCH_ZERO_OR_INVALID not in normalized.anomaly_flags:
            timestamps.append(RecoveredTimestamp(
                raw_timestamp=value, detected_format=detected,
                utc_timestamp_iso=normalized.utc_timestamp_iso,
            ))
    confidence = 0.55
    if structured and timestamps:
        confidence = 0.96
    elif timestamps and iocs:
        confidence = 0.88 if table else 0.85
    elif structured:
        confidence = 0.78
    elif timestamps or iocs:
        confidence = 0.70
    return Find(position, table, text, fields, tuple(timestamps), iocs, confidence)


def text_fragments(raw: bytes) -> Iterator[tuple[int, str]]:
    text = raw.decode("utf-8", errors="surrogateescape")
    position = cursor = 0
    for match in FRAGMENT.finditer(text):
        position += len(text[cursor:match.start()].encode("utf-8", errors="surrogateescape"))
        fragment = match[0]
        leading = fragment[:len(fragment) - len(fragment.lstrip())]
        start = position + len(leading.encode("utf-8"))
        yield start, fragment.strip()
        position += len(fragment.encode("utf-8"))
        cursor = match.end()


def scan_region(layout: Layout, region: Region) -> Iterator[Find]:
    raw = layout.data[region.start:region.end]
    spans = []
    if region.table_leaf:
        position = 0
        while position < len(raw) - 6:
            try:
                end, fields, numeric = decode_cell(raw, position, layout.encoding)
            except ValueError:
                position += 1
                continue
            find = make_find(region.start + position, region.table, fields, numeric, True)
            if find is not None:
                spans.append((position, end))
                yield find
                position = end
            else:
                position += 1

    remaining = iter(spans)
    span = next(remaining, None)
    for offset, text in text_fragments(raw):
        while span and span[1] <= offset:
            span = next(remaining, None)
        if span and span[0] <= offset < span[1]:
            continue
        if len(text) >= 6:
            find = make_find(region.start + offset, region.table, (text,), [], False)
            if find is not None:
                yield find


def exclude_live(connection: sqlite3.Connection, finds: list[Find]) -> list[Find]:
    candidates: dict[str, dict[str, set[int]]] = {}
    field_sets = [{field.strip() for field in find.fields if field.strip()} for find in finds]
    for index, fields in enumerate(field_sets):
        for field in fields:
            candidates.setdefault(field[:6], {}).setdefault(field, set()).add(index)
    timestamp_sets = [{item.raw_timestamp for item in find.timestamps} for find in finds]
    if not candidates:
        return []
    live = set()
    tables = [row[1] for row in connection.execute("PRAGMA main.table_list") if row[2] == "table"]
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        for row in connection.execute(f"SELECT * FROM main.{quoted}"):
            matches: dict[int, set[str]] = {}
            values = []
            for value in row:
                if isinstance(value, bytes):
                    try:
                        value = value.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                if not isinstance(value, (str, int)):
                    continue
                value = str(value).strip()
                values.append(value)
                for position in range(len(value)):
                    for field, indexes in candidates.get(value[position:position + 6], {}).items():
                        if value.startswith(field, position):
                            for index in indexes - live:
                                matches.setdefault(index, set()).add(field)
            if matches:
                row_timestamps = {
                    timestamp for value in values for timestamp in EPOCH.findall(URL.sub(" ", value))
                }
                live.update(
                    index for index, fields in matches.items()
                    if fields == field_sets[index] and timestamp_sets[index] <= row_timestamps
                )
    return [find for index, find in enumerate(finds) if index not in live]


def carve_database(path: Path) -> list[Find]:
    with (
        path.open("rb") as source,
        mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data,
        closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection,
    ):
        layout = Layout(data)
        connection.text_factory = lambda value: value.decode("utf-8", errors="replace")
        connection.execute("PRAGMA trusted_schema=OFF")
        roots = connection.execute(
            "SELECT rootpage, tbl_name FROM sqlite_schema WHERE rootpage > 0 ORDER BY rootpage"
        ).fetchall()
        seen: set[int] = set()
        regions = [*layout.freelist()]
        for root, table in [(1, "sqlite_schema"), *roots]:
            regions.extend(layout.btree(root, table, seen))

        unique: dict[tuple[str, tuple[RecoveredTimestamp, ...]], Find] = {}
        for region in regions:
            for find in scan_region(layout, region):
                key = (find.text, find.timestamps)
                previous = unique.get(key)
                if previous is None or find.confidence > previous.confidence:
                    unique[key] = find
        return sorted(exclude_live(connection, list(unique.values())), key=lambda item: item.offset)

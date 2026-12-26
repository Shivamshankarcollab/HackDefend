"""Generate synthetic timeline, recovery, and APK analysis evidence."""

import base64
import csv
import hashlib
import json
import sqlite3
import struct
import zlib
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID


DEMO_DIR = Path(__file__).resolve().parent / "demo_case"
BASE_TIME = datetime(2025, 7, 16, 8, 0, tzinfo=timezone.utc)
SYNTHETIC_DOMAIN = "sync-update.demo-lab.example"
SYNTHETIC_URL = f"http://{SYNTHETIC_DOMAIN}/update"
BANK_PACKAGE = "test.forensics.bankupdate"


def device_epoch_ms(minutes: int) -> int:
    observed = BASE_TIME + timedelta(minutes=minutes + 5)
    return int(observed.timestamp() * 1000)


def write_device_db(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA page_size = 4096")
        db.execute("PRAGMA secure_delete = OFF")
        db.executescript(
            """
            CREATE TABLE sms (
                _id INTEGER PRIMARY KEY, address TEXT NOT NULL, date INTEGER NOT NULL,
                date_sent INTEGER, type INTEGER NOT NULL, body TEXT NOT NULL,
                read INTEGER NOT NULL
            );
            CREATE TABLE calls (
                _id INTEGER PRIMARY KEY, number TEXT NOT NULL, date INTEGER NOT NULL,
                duration INTEGER NOT NULL, type INTEGER NOT NULL
            );
            """
        )
        db.executemany(
            "INSERT INTO sms VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (1, "+12025550127", device_epoch_ms(0), device_epoch_ms(0), 1,
                 f"Example Bank notice: verify your app update at {SYNTHETIC_URL}", 1),
                (2, "+12025550109", device_epoch_ms(8), None, 2,
                 "Can you call me after the meeting?", 1),
            ],
        )
        db.executemany(
            "INSERT INTO calls VALUES (?, ?, ?, ?, ?)",
            [
                (1, "+12025550109", device_epoch_ms(12), 47, 2),
                (2, "+12025550148", device_epoch_ms(21), 0, 3),
            ],
        )

        db.commit()
        db.executemany(
            "INSERT INTO sms VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (3, "+12025550127", device_epoch_ms(15), None, 1,
                 f"Deleted bank OTP 729314; timestamp={device_epoch_ms(15)}; "
                 f"URL {SYNTHETIC_URL}; phone +12025550127", 1),
                (4, "+12025550148", device_epoch_ms(17), None, 1,
                 f"Deleted SMS follow-up; timestamp={device_epoch_ms(17)}; "
                 f"URL {SYNTHETIC_URL}; phone +12025550148", 1),
            ],
        )
        db.commit()
        db.execute("DELETE FROM sms WHERE _id IN (?, ?)", (3, 4))


def write_dns(path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["timestamp", "client_ip", "resolver_ip", "qname", "qtype", "rcode"])
        writer.writerows(
            [
                ("2025-07-16T08:02:11Z", "192.0.2.42", "198.51.100.53",
                 "updates.android.example", "A", "NOERROR"),
                ("2025-07-16T08:04:20Z", "192.0.2.42", "198.51.100.53",
                 SYNTHETIC_DOMAIN, "A", "NOERROR"),
                ("2025-07-16T08:06:34Z", "192.0.2.42", "198.51.100.53",
                 "connectivity.android.example", "AAAA", "NOERROR"),
            ]
        )


def write_logcat(path: Path) -> None:
    path.write_text(
        "--------- beginning of main\n"
        f"07-16 08:07:00.000  1102  1140 I PackageManager: "
        f"Installing package {BANK_PACKAGE} from {SYNTHETIC_URL}\n"
        f"07-16 08:15:00.000  1451  1518 I ActivityTaskManager: "
        f"START u0 {{act=android.intent.action.MAIN cmp={BANK_PACKAGE}/.MainActivity}}\n"
        f"07-16 11:15:00.000  1451  1518 I ActivityTaskManager: "
        f"Displayed {BANK_PACKAGE}/.MainActivity: +139ms\n"
        "07-16 11:16:00.000   872   930 I ConnectivityService: Validated network\n",
        encoding="utf-8",
    )


def write_filesystem(path: Path) -> None:
    records = [
        {
            "path": "/storage/emulated/0/Download/invoice.pdf",
            "created_at": "2025-07-16T13:35:00+05:30",
            "modified_at": "2025-07-16T13:40:00+05:30",
            "size_bytes": 40182,
        },
        {
            "path": "/data/user/0/com.example.store/files/state.json",
            "created_at": "2025-07-16T09:00:00Z",
            "modified_at": "2025-07-15T20:00:00Z",
            "size_bytes": 1049,
        },
    ]
    path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")


def fixture_signer() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Forensics Demo Fixture")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(BASE_TIME)
        .not_valid_after(BASE_TIME + timedelta(days=7300))
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def leb128(length: int) -> bytes:
    encoded = bytearray()
    while length >= 128:
        encoded.append((length & 127) | 128)
        length >>= 7
    encoded.append(length)
    return bytes(encoded)


def string_only_dex(strings: list[str]) -> bytes:
    strings = sorted(set(strings))
    header_size = 112
    data_offset = header_size + 4 * len(strings)
    body = bytearray()
    offsets = []
    for value in strings:
        entry = value.encode("ascii")
        offsets.append(data_offset + len(body))
        body += leb128(len(entry)) + entry + b"\x00"
    body += b"\x00" * (-(data_offset + len(body)) % 4)
    map_offset = data_offset + len(body)
    map_items = (
        (0x0000, 1, 0),
        (0x0001, len(strings), header_size),
        (0x2002, len(strings), data_offset),
        (0x1000, 1, map_offset),
    )
    body += struct.pack("<I", len(map_items))
    for kind, count, offset in map_items:
        body += struct.pack("<HHII", kind, 0, count, offset)
    dex = bytearray(b"dex\n035\x00" + b"\x00" * 24)
    dex += struct.pack(
        "<20I", data_offset + len(body), header_size, 0x12345678,
        0, 0, map_offset, len(strings), header_size,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len(body), data_offset,
    )
    dex += struct.pack(f"<{len(offsets)}I", *offsets) + body
    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]))
    return bytes(dex)


def digest_line(data: bytes) -> bytes:
    return base64.b64encode(hashlib.sha256(data).digest())


def write_apk(path: Path, signer: tuple[rsa.RSAPrivateKey, x509.Certificate], *, bank: bool) -> None:
    key, certificate = signer
    name = "FakeBank Update" if bank else "System Helper"
    package = BANK_PACKAGE if bank else "test.forensics.systemhelper"
    permissions = ["READ_SMS", "INTERNET", "RECEIVE_BOOT_COMPLETED"]
    if bank:
        permissions.append("RECEIVE_SMS")
    manifest_permissions = "".join(
        f'<uses-permission android:name="android.permission.{permission}"/>'
        for permission in permissions
    )
    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}" android:versionName="1.2" android:versionCode="12">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="32"/>
    {manifest_permissions}
    <application android:label="@string/app_name">
        <activity android:name=".MainActivity" android:exported="true"/>
        <receiver android:name=".BootNoticeReceiver" android:exported="true">
            <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
            {"<intent-filter><action android:name='android.provider.Telephony.SMS_RECEIVED'/></intent-filter>" if bank else ""}
        </receiver>
    </application>
</manifest>
"""
    url_token = base64.b64encode(SYNTHETIC_URL.encode()).decode() if bank else SYNTHETIC_URL
    members = {
        "AndroidManifest.xml": manifest.encode(),
        "classes.dex": string_only_dex([url_token, "https://www.google.com/", "Demo forensics fixture"]),
        "res/values/strings.xml": f'<resources><string name="app_name">{name}</string></resources>'.encode(),
    }
    sections = {
        name: b"Name: " + name.encode() + b"\r\nSHA-256-Digest: " + digest_line(data) + b"\r\n\r\n"
        for name, data in members.items()
    }
    jar_manifest = b"Manifest-Version: 1.0\r\n\r\n" + b"".join(sections.values())
    sf = (
        b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: " + digest_line(jar_manifest)
        + b"\r\n\r\n" + b"".join(
            b"Name: " + name.encode() + b"\r\nSHA-256-Digest: " + digest_line(section) + b"\r\n\r\n"
            for name, section in sections.items()
        )
    )
    signature = (
        pkcs7.PKCS7SignatureBuilder().set_data(sf).add_signer(certificate, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
    )
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("META-INF/MANIFEST.MF", jar_manifest)
        archive.writestr("META-INF/DEMO.SF", sf)
        archive.writestr("META-INF/DEMO.RSA", signature)
        for member, content in members.items():
            archive.writestr(member, content)


def main(output_dir: Path = DEMO_DIR) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    signer = fixture_signer()
    generators = {
        "sms_calls.db": write_device_db,
        "dns_logs.csv": write_dns,
        "logcat.txt": write_logcat,
        "filesystem_meta.json": write_filesystem,
        "FakeBank_Update.apk": lambda path: write_apk(path, signer, bank=True),
        "System_Helper.apk": lambda path: write_apk(path, signer, bank=False),
    }
    with TemporaryDirectory(prefix=".generate-", dir=output_dir) as temporary:
        stage = Path(temporary)
        for filename, generate in generators.items():
            generate(stage / filename)
        for filename in generators:
            (stage / filename).replace(output_dir / filename)
            print(output_dir / filename)


if __name__ == "__main__":
    main()

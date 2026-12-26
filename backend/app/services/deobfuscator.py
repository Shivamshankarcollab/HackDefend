import base64
import binascii
import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from ..module3_models import DecodedIndicator, Indicator


URL = re.compile(r"""https?://[^\s<>"'\x00-\x1f]+""", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
DOMAIN = re.compile(
    r"(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}(?![\w.-])",
    re.I,
)
HEX = re.compile(r"(?<!\w)(?:0[xX])?([a-fA-F0-9]{14,4096})(?!\w)")
BASE64 = re.compile(r"(?<![\w+/=-])([A-Za-z0-9+/_-]{12,4096}={0,2})(?![\w+/=-])")
ALLOWLIST = {"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "android.com", "w3.org"}
COMMON_TLDS = {
    "app", "biz", "cloud", "club", "com", "dev", "digital", "edu", "example",
    "gov", "info", "live", "mil", "net", "online", "org", "site", "test", "top", "xyz",
}


def allowed_host(host: str) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in ALLOWLIST)


def host_indicator(host: str) -> Indicator | None:
    host = host.lower().rstrip(".")
    if allowed_host(host):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) <= 253 and DOMAIN.fullmatch(host):
            return Indicator(ioc_type="domain", value=host)
        return None
    return Indicator(ioc_type="ip", value=str(address))


def extract_network_iocs(value: str, *, include_url_hosts: bool = True) -> Iterator[Indicator]:
    # Mask URLs before looking for standalone hosts, so a path or an allowlisted
    # host does not accidentally become a separate standalone IOC.
    for match in URL.finditer(value):
        url = match[0].rstrip(".,;!)]}")
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        indicator = host_indicator(host) if host else None
        if indicator is not None:
            yield Indicator(ioc_type="url", value=url)
            if include_url_hosts:
                yield indicator
    remaining = URL.sub(" ", value)
    for match in IPV4.finditer(remaining):
        try:
            ip = ipaddress.IPv4Address(match[0])
        except ValueError:
            continue
        yield Indicator(ioc_type="ip", value=str(ip))
    for match in DOMAIN.finditer(remaining):
        domain = match[0].lower()
        suffix = domain.rsplit(".", 1)[-1]
        if (len(suffix) == 2 or suffix in COMMON_TLDS) and not allowed_host(domain):
            yield Indicator(ioc_type="domain", value=domain)


def decode_iocs(value: str) -> Iterator[DecodedIndicator]:
    for pattern, encoding in ((HEX, "hex"), (BASE64, "base64")):
        for match in pattern.finditer(value):
            token = match[1]
            try:
                if encoding == "hex":
                    decoded = bytes.fromhex(token).decode("utf-8")
                else:
                    if len(token) % 4 == 1 or "=" in token and len(token) % 4:
                        continue
                    padded = token + "=" * (-len(token) % 4)
                    decoded = base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
            except (ValueError, binascii.Error):
                continue
            if any(not (char.isprintable() or char in "\t\r\n") for char in decoded):
                continue
            # A URL host is derived during attribution. Keep other standalone
            # indicators found in the same decoded value.
            indicators = set(extract_network_iocs(decoded, include_url_hosts=False))
            for item in sorted(indicators, key=lambda ioc: (ioc.ioc_type, ioc.value)):
                if encoding == "hex" and item.ioc_type == "domain":
                    continue
                yield DecodedIndicator(
                    encoded_value=match[0], encoding_type=encoding,
                    decoded_value=item.value, ioc_type=item.ioc_type,
                )

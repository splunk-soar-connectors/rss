# This source file is parser.py.
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
import re
import socket
from ipaddress import IPv4Address, IPv6Address
from unicodedata import bidirectional, normalize
from urllib.parse import unquote, urlsplit

import phantom.app as phantom
import phantom.utils as ph_utils

try:
    import idna
except ImportError:
    idna = None


_container_common = {
    "run_automation": False  # Don't run any playbooks, when this artifact is added
}

PROSE_WRAPPERS = {
    '"': '"',
    "'": "'",
    "`": "`",
    "<": ">",
    "(": ")",
    "[": "]",
    "{": "}",
    "“": "”",
    "‘": "’",
}
PROSE_QUOTES = ('"', "'", "`", "“", "‘")
PROSE_QUOTE_CLOSERS = tuple(PROSE_WRAPPERS[quote] for quote in PROSE_QUOTES)
PROSE_OPENERS = "".join(PROSE_WRAPPERS)
MAX_PROSE_WRAPPERS = 8
PROSE_SPACE = r"\t\n\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
# A prose candidate starts at the beginning of a token, including any wrappers.
URI_REGEX = rf"(?<![^{PROSE_SPACE}])[{re.escape(PROSE_OPENERS)}]{{0,{MAX_PROSE_WRAPPERS}}}https?://[^{PROSE_SPACE}]+"
COMBINED_PROSE_URL = re.compile(r",https?://", re.IGNORECASE | re.ASCII)
PROSE_PARENTHESES = re.compile(r"[()]")
PROSE_BRACKETS = re.compile(r"[\[\]]")
URI_SCHEME = re.compile(r"https?://", re.IGNORECASE | re.ASCII)
AUTHORITY_END = re.compile(r"[/?#]")
# Bound the input retained by the component parser without limiting paths or queries.
MAX_AUTHORITY_LENGTH = 4096
INVALID_URI_CHARACTER = re.compile(r"[^A-Za-z0-9._~:/?#\[\]@!$%&'()*+,;=\u0080-\U0010ffff-]")
INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
HOST_DELIMITERS = re.compile(r"[\s#%/:<>?@\[\]\\^|]")
BRACKETED_IPV6 = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::[0-9]+)?")
DNS_DOTS = str.maketrans("。．｡", "...")
UNICODE_JOINERS = str.maketrans("", "", "\u200c\u200d")
DNS_LABEL = re.compile(rb"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
HTML_WHITESPACE = " \t\n\r\f"
EMAIL_REGEX = r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
EMAIL_REGEX2 = r'".*"@[A-Z0-9.-]+\.[A-Z]{2,}\b'
HASH_REGEX = r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b"
IP_REGEX = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
IPV6_REGEX = r"(?<![0-9A-Fa-f:.])((([0-9A-Fa-f]{1,4}:){7}([0-9A-Fa-f]{1,4}|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){6}(:[0-9A-Fa-f]{1,4}|((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))"
IPV6_REGEX += (
    r"|(([0-9A-Fa-f]{1,4}:){5}(((:[0-9A-Fa-f]{1,4}){1,2})|:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|"
)
IPV6_REGEX += (
    r"(([0-9A-Fa-f]{1,4}:){4}(((:[0-9A-Fa-f]{1,4}){1,3})|((:[0-9A-Fa-f]{1,4})?:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
)
IPV6_REGEX += (
    r"(([0-9A-Fa-f]{1,4}:){3}(((:[0-9A-Fa-f]{1,4}){1,4})|((:[0-9A-Fa-f]{1,4}){0,2}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
)
IPV6_REGEX += (
    r"(([0-9A-Fa-f]{1,4}:){2}(((:[0-9A-Fa-f]{1,4}){1,5})|((:[0-9A-Fa-f]{1,4}){0,3}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
)
IPV6_REGEX += (
    r"(([0-9A-Fa-f]{1,4}:){1}(((:[0-9A-Fa-f]{1,4}){1,6})|((:[0-9A-Fa-f]{1,4}){0,4}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
)
IPV6_REGEX += (
    r"(:(((:[0-9A-Fa-f]{1,4}){1,7})|((:[0-9A-Fa-f]{1,4}){0,5}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))(%.+)?\s*"
)


IPV6_REGEX = IPV6_REGEX.removesuffix(r"\s*") + r"(?![0-9A-Fa-f:])"


def _url_authority(url):
    scheme = URI_SCHEME.match(url)
    if not scheme:
        return None
    limit = scheme.end() + MAX_AUTHORITY_LENGTH
    delimiter = AUTHORITY_END.search(url, scheme.end(), limit + 1)
    end = delimiter.start() if delimiter else len(url)
    return url[:end] if end <= limit else None


def _extract_domain_from_url(url):
    authority = _url_authority(url)
    if authority is None:
        return None
    try:
        domain = phantom.get_host_from_url(authority)
    except ValueError:
        return None
    if domain and not _is_ip(domain):
        return domain
    return None


def _is_ip(input_ip):
    if ph_utils.is_ip(input_ip):
        return True

    return bool(is_ipv6(input_ip))


def _balanced_delimiters(url, delimiters, opener):
    depth = 0
    for match in delimiters.finditer(url):
        depth += 1 if match.group() == opener else -1
        if depth < 0:
            return False
    return depth == 0


def _clean_url(url):
    start = 0
    while url[start : start + 1] in PROSE_WRAPPERS:
        if start == MAX_PROSE_WRAPPERS:
            return None
        start += 1
    openers = url[:start]
    if openers:
        closers = "".join(PROSE_WRAPPERS[opener] for opener in reversed(openers))
        url = url.rstrip(".,;:!?")
        if not url.endswith(closers):
            return None
        candidate = url[start : -len(closers)]
        if openers[-1] in PROSE_QUOTES:
            return None if candidate.endswith(closers[0]) else candidate
    else:
        if COMBINED_PROSE_URL.search(url):
            return None
        candidate = url.rstrip(".,")
        suffix = url[len(candidate) :]
        if "," in suffix or (suffix and ("?" in url or "#" in url)):
            return None
        if suffix and candidate.endswith("/"):
            if suffix not in (".", ".."):
                return None
            candidate = url
    inner_angle = openers.endswith("<")
    if candidate.endswith(PROSE_QUOTE_CLOSERS) and not (
        inner_angle and candidate.endswith(("'", "’"))
    ):
        return None
    if candidate.endswith("]") and not _balanced_delimiters(candidate, PROSE_BRACKETS, "["):
        return None
    check_parentheses = not inner_angle and (not openers or "(" in openers)
    if check_parentheses and not _balanced_delimiters(candidate, PROSE_PARENTHESES, "("):
        return None
    return candidate


def _encode_dns_host(host):
    host = host.translate(DNS_DOTS)
    labels = host.lower().split(".")
    if host.isascii() and not any(label.startswith("xn--") for label in labels):
        return host.encode("ascii").removesuffix(b".")
    if idna is None or "xn--" in labels:
        return b""
    try:
        mapped_host = idna.uts46_remap(host, std3_rules=True, transitional=False)
        encoded_labels = []
        decoded_labels = []
        for label in mapped_host.removesuffix(".").split("."):
            # A DNS wire label cannot fit more than 63 mapped code points.
            if len(label) > 63:
                return b""
            if label.startswith("xn--"):
                encoded = label.encode("ascii")
                decoded = idna.ulabel(encoded)
                if idna.alabel(decoded) != encoded:
                    return b""
            else:
                decoded = label
                encoded = label.encode("ascii") if label.isascii() else idna.alabel(label)
            encoded_labels.append(encoded)
            decoded_labels.append(decoded)
        if any(
            bidirectional(char) in ("R", "AL", "AN") for label in decoded_labels for char in label
        ):
            for label in decoded_labels:
                idna.check_bidi(label, check_ltr=True)
        return b".".join(encoded_labels)
    except IndexError:
        # Older idna versions can raise IndexError for malformed labels.
        return b""


def _is_valid_url(url):
    authority = _url_authority(url)
    if authority is None:
        return False
    if (
        url.count("#") > 1
        or INVALID_URI_CHARACTER.search(url)
        or INVALID_PERCENT_ESCAPE.search(url)
    ):
        return False
    if not url.isprintable():
        # Hostname joiners still need IDNA context checks. Userinfo must be printable.
        userinfo, _, host_port = authority.rpartition("@")
        if (userinfo and not userinfo.isprintable()) or not host_port.translate(
            UNICODE_JOINERS
        ).isprintable():
            return False
        if (
            len(url) > len(authority)
            and not url[len(authority) :].translate(UNICODE_JOINERS).isprintable()
        ):
            return False
    try:
        parts = urlsplit(authority)
        if parts.netloc.count("@") > 1:
            return False
        host_port = parts.netloc.rpartition("@")[2]
        if host_port.startswith("["):
            literal = BRACKETED_IPV6.fullmatch(host_port)
            if literal is None:
                return False
            IPv6Address(literal.group(1))
        else:
            # Preserve the original spelling for IDNA mapping and validation.
            host = unquote(host_port.partition(":")[0], errors="strict")
            if not host.translate(UNICODE_JOINERS).isprintable() or HOST_DELIMITERS.search(
                normalize("NFKC", host)
            ):
                return False
            encoded_host = _encode_dns_host(host)
            encoded_labels = encoded_host.split(b".")
            if len(encoded_host) > 253 or not all(
                DNS_LABEL.fullmatch(label) for label in encoded_labels
            ):
                return False
            if len(encoded_labels) == 4 and all(label.isdigit() for label in encoded_labels):
                IPv4Address(encoded_host.decode("ascii"))
        port = parts.port
        return port is None or 0 <= port <= 65535
    except (ValueError, OverflowError):
        return False


def is_ipv6(input_ip):
    try:
        socket.inet_pton(socket.AF_INET6, input_ip)
    except BaseException:  # not a valid v6 address
        return False

    return True


class TextIOCParser:
    BASE_PATTERNS = [
        {
            "cef": "ip",  # Name of CEF field
            "pattern": IP_REGEX,  # Regex to match
            "name": "IP Artifact",  # Name of artifact
            "validator": _is_ip,  # Additional function to verify matched string (Should return true or false)
        },
        {"cef": "ip", "pattern": IPV6_REGEX, "name": "IP Artifact", "validator": _is_ip},
        {
            "cef": "requestURL",
            "pattern": URI_REGEX,
            "name": "URL Artifact",
            "clean": _clean_url,  # Additional cleaning of data from regex (Should return a string)
            "validator": _is_valid_url,
            "subtypes": [  # Additional IOCs to find in a matched one
                # If you really wanted to, you could also have subtypes in the subtypes
                {
                    "cef": "domain",
                    "name": "Domain Artifact",
                    "callback": _extract_domain_from_url,  # Method to extract substring
                }
            ],
            # We dont need to worry about the case where an IP is the 'main' part of the url, since the two
            # IP regexes are already going to find those
        },
        {"cef": "fileHash", "pattern": HASH_REGEX, "name": "Hash Artifact"},
        {
            "cef": "email",
            "pattern": EMAIL_REGEX,
            "name": "Email Artifact",
            "subtypes": [
                {
                    "cef": "domain",
                    "name": "Domain Artifact",
                    "callback": lambda x: x[x.rfind("@") + 1 :],
                    "validator": lambda x: not _is_ip(x),
                }
            ],
        },
        {
            "cef": "email",
            "pattern": EMAIL_REGEX2,
            "name": "Email Artifact",
            "subtypes": [
                {
                    "cef": "domain",
                    "name": "Domain Artifact",
                    "callback": lambda x: x[x.rfind("@") + 1 :],
                    "validator": lambda x: not _is_ip(x),
                }
            ],
        },
    ]

    def __init__(self, patterns=None):
        pattern_definitions = self.BASE_PATTERNS if patterns is None else patterns
        self.patterns = [dict(pattern) for pattern in pattern_definitions]
        self.found_values = set()
        self.added_artifacts = 0

    def _create_artifact(self, artifacts, value, cef, name):
        artifact = {}
        artifact["source_data_identifier"] = self.added_artifacts
        artifact["cef"] = {cef: value}
        artifact["name"] = name
        artifacts.append(artifact)
        self.added_artifacts += 1
        self.found_values.add(value)

    def _parse_ioc_subtype(self, artifacts, value, subtype):
        callback = subtype.get("callback")
        if callback:
            sub_val = callback(value)
            self._pass_over_value(artifacts, sub_val, subtype)

    def _pass_over_value(self, artifacts, value, ioc, *, prose=True):
        validator = ioc.get("validator")
        clean = ioc.get("clean") if prose else None
        subtypes = ioc.get("subtypes", [])
        if not value:
            return
        if value in self.found_values:
            return
        if clean:
            value = clean(value)
        if not value or value in self.found_values or (validator and not validator(value)):
            return
        self._create_artifact(artifacts, value, ioc["cef"], ioc["name"])
        for st in subtypes:
            self._parse_ioc_subtype(artifacts, value, st)

    def parse_to_artifacts(self, text, *, url_text=None, link_destinations=()):
        artifacts = []
        all_text = " ".join((text, *link_destinations)) if link_destinations else text
        if url_text is None:
            url_text = text
        destinations = [value.strip(HTML_WHITESPACE) for value in link_destinations]
        for ioc in self.patterns:
            is_url = ioc["cef"] == "requestURL"
            regexp = re.compile(ioc["pattern"], re.IGNORECASE)
            for match in regexp.finditer(url_text if is_url else all_text):
                value = match.group(0) if is_url else match.group(0).strip()
                self._pass_over_value(artifacts, value, ioc)
            if is_url:
                for destination in destinations:
                    self._pass_over_value(artifacts, destination, ioc, prose=False)
        return artifacts

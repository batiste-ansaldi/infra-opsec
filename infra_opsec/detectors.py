"""Generic leak detectors. Each takes a line of text and returns Match objects.

Known false positives: a version string that happens to be a private address
is reported, and so is code that reads an attribute named like a suffix without
calling or importing it.
"""
import ipaddress
import re
from typing import NamedTuple


class Match(NamedTuple):
    kind: str
    start: int
    end: int
    value: str


# RFC 1918, written as (integer address, prefix length) so that the source
# itself holds no dotted private-range literal for the self-audit to trip on.
_PRIVATE_NETS = tuple(
    ipaddress.IPv4Network(spec)
    for spec in (
        (10 << 24, 8),
        ((172 << 24) | (16 << 16), 12),
        ((192 << 24) | (168 << 16), 16),
    )
)
# Digits or a dotted digit run may not touch the address on either side, so
# "1.2.3.4.5", "x10.0.0.5" and "10.0.0.5.7" are not candidates. A trailing
# "/24" or ":8080" is allowed; only the address itself is reported.
_IPV4 = re.compile(r"(?<!\w)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\w)(?!\.\d)")

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_DOMAIN = re.compile(
    rf"(?<![\w.-])((?:{_LABEL}\.)+(?:lan|local|internal|home\.arpa))(?![\w-])(?!\.[A-Za-z0-9])",
    re.IGNORECASE,
)

# The module path of a Python import statement. A plain import has to end there
# (or at a comment), so that prose such as "import logs from <host>" is not one.
_MODULE = r"[\w.]+(?:[ \t]+as[ \t]+\w+)?"
_IMPORT = re.compile(
    rf"\s*(?:from[ \t]+([\w.]+)[ \t]+import\b"
    rf"|import[ \t]+({_MODULE}(?:[ \t]*,[ \t]*{_MODULE})*)(?=\s*(?:[#;]|$)))"
)

_HOME = re.compile(r"(?<![\w.~-])(/(?:home|Users)/)([A-Za-z0-9][A-Za-z0-9._-]*)")
_NOT_PERSONAL = frozenset(
    {"runner", "runneradmin", "user", "username", "example", "shared", "guest",
     "linuxbrew"}
)


def _is_private_ipv4(text):
    octets = text.split(".")
    if any(len(o) > 1 and o[0] == "0" for o in octets):
        return False  # leading zeros are ambiguous (octal); reject
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:  # e.g. 10.999.999.999
        return False
    return any(ip in net for net in _PRIVATE_NETS)


def _is_whole_block(address, rest):
    """An entire RFC 1918 block written with its own prefix names no network."""
    ip = ipaddress.IPv4Address(address)
    return any(ip == net.network_address and re.match(rf"/{net.prefixlen}(?!\w)", rest)
               for net in _PRIVATE_NETS)


def find_private_ips(line):
    return [
        Match("private-ip", m.start(1), m.end(1), m.group(1))
        for m in _IPV4.finditer(line)
        if _is_private_ipv4(m.group(1))
        and not _is_whole_block(m.group(1), line[m.end(1):])
    ]


def _is_code_or_cluster_dns(line, m, imported):
    name = m.group(1).lower()
    if name == "cluster.local" or name.endswith(".cluster.local"):
        return True  # Kubernetes service names, the same in every cluster
    if not name.endswith(".local"):
        return False
    if line.startswith("(", m.end(1)):
        return True  # a call, such as threading.local()
    return any(start <= m.start(1) and m.end(1) <= end for start, end in imported)


def find_internal_domains(line):
    statement = _IMPORT.match(line)
    imported = [statement.span(g) for g in (1, 2) if statement and statement.group(g)]
    return [
        Match("internal-domain", m.start(1), m.end(1), m.group(1))
        for m in _DOMAIN.finditer(line)
        if not _is_code_or_cluster_dns(line, m, imported)
    ]


def find_home_paths(line):
    out = []
    for m in _HOME.finditer(line):
        name = m.group(2).rstrip(".")
        if name and name.lower() not in _NOT_PERSONAL:
            out.append(Match("home-path", m.start(), m.start(2) + len(name), m.group(1) + name))
    return out


# Extensions that hide a domain used as a file name ("<host>.yml").
_EXTENSIONS = frozenset(
    "yml yaml json ini cfg conf toml txt md j2 env sh py crt cer key pem pub csr zone "
    "hosts service network nix tf tfvars xml properties bak old orig example sample "
    "bin log csv sql db png jpg svg pdf zip tar gz tgz xz p12 pfx kdbx pcap".split()
)
# Stems of conventional per-machine override files, which are not host names.
_OVERRIDE_STEMS = frozenset(
    {"settings", "config", "compose", "docker-compose", "application", "appsettings",
     "env", "override"}
)


def find_name_domains(path):
    """Internal domains followed by file extensions in a path segment."""
    out, offset = [], 0
    for segment in path.split("/"):
        stem, dot, extension = segment.rpartition(".")
        while dot and extension.lower() in _EXTENSIONS:
            for m in find_internal_domains(stem):
                labels = m.value.lower().split(".")
                if labels[-1] == "local" and labels[-2] in _OVERRIDE_STEMS:
                    continue
                out.append(Match(m.kind, offset + m.start, offset + m.end, m.value))
            stem, dot, extension = stem.rpartition(".")
        offset += len(segment) + 1
    return out


def find_all(line):
    return find_private_ips(line) + find_internal_domains(line) + find_home_paths(line)

"""Denylist loaders: plain text, hosts file, Ansible INI / YAML / JSON inventory.

A denylist holds values that must never appear in a published repository.
Values are lowercased and matched on token boundaries (see Denylist.find).
Error messages carry line numbers only, never the values read.
"""
import ipaddress
import json
import re
import shlex
from pathlib import Path

from . import miniyaml

MAX_RANGE = 256
MAX_BYTES = 5 * 1024 * 1024
FORMATS = ("auto", "text", "hosts", "ini", "yaml", "json")
_LOCAL_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
     "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
     "ip6-allhosts", "broadcasthost"}
)
_HOST_VARS = ("ansible_host", "ansible_ssh_host")
_RANGE = re.compile(r"\[(\d+):(\d+)\]|\[([a-z]):([a-z])\]")


class DenylistError(Exception):
    pass


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class Denylist:
    def __init__(self, values):
        self.values = frozenset(v.strip().lower() for v in values if v and v.strip())
        ips = sorted((v for v in self.values if _is_ip(v)), key=len, reverse=True)
        names = sorted((v for v in self.values if not _is_ip(v)), key=len, reverse=True)
        # Token boundary: letters, digits, '_' and '-' never touch a match. An
        # IP also may not continue as "x.1.2.3.4" or "1.2.3.4.5".
        self._ip_re = self._compile(ips, r"(?<![\w-])(?<!\d\.)", r"(?![\w-])(?!\.\d)")
        self._name_re = self._compile(names, r"(?<![\w-])", r"(?![\w-])")

    @staticmethod
    def _compile(values, before, after):
        if not values:
            return None
        body = "|".join(re.escape(v) for v in values)
        return re.compile(f"{before}(?:{body}){after}", re.IGNORECASE)

    def __len__(self):
        return len(self.values)

    def find(self, line):
        """Return (start, end, value) for every denylisted token in line."""
        found = []
        for rx in (self._ip_re, self._name_re):
            if rx:
                found += [(m.start(), m.end(), m.group().lower()) for m in rx.finditer(line)]
        return found


def _meaningful(text):
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if line:
            yield n, line


def _parse_text(text):
    return [line for _, line in _meaningful(text)]


def _parse_hosts(text):
    out = []
    for n, line in _meaningful(text):
        parts = line.split()
        try:
            ip = ipaddress.ip_address(parts[0].split("%")[0])
        except ValueError:
            raise DenylistError(f"line {n}: not a hosts-file entry") from None
        if not (ip.is_loopback or ip.is_unspecified):
            out.append(parts[0])
        out += [p for p in parts[1:] if p.lower() not in _LOCAL_NAMES]
    return out


def _expand(pattern, n):
    m = _RANGE.search(pattern)
    if not m:
        return [pattern]
    if m.group(1) is not None:
        lo, hi = m.group(1), m.group(2)
        width = len(lo) if lo.startswith("0") else 0
        items = [str(i).zfill(width) for i in range(int(lo), int(hi) + 1)]
    else:
        items = [chr(c) for c in range(ord(m.group(3)), ord(m.group(4)) + 1)]
    out = []
    for item in items:
        out += _expand(pattern[: m.start()] + item + pattern[m.end():], n)
        if len(out) > MAX_RANGE:
            raise DenylistError(f"line {n}: host range expands to more than {MAX_RANGE} hosts")
    return out


def _parse_ini(text):
    out = []
    hosts_section = True
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise DenylistError(f"line {n}: malformed section header")
            hosts_section = not line[1:-1].endswith((":vars", ":children"))
            continue
        if not hosts_section:
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            raise DenylistError(f"line {n}: unbalanced quotes") from None
        if not tokens:
            continue
        host = tokens[0]
        if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
            host = host.rsplit(":", 1)[0]
        out += _expand(host, n)
        for token in tokens[1:]:
            key, _, value = token.partition("=")
            if key in _HOST_VARS and value:
                out.append(value)
    return out


def _hostvar_values(hostvars):
    if not isinstance(hostvars, dict):
        return []
    return [hostvars[k] for k in _HOST_VARS if isinstance(hostvars.get(k), str)]


def _walk_tree(node, out):
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key == "hosts" and isinstance(value, dict):
            for host, hostvars in value.items():
                out.append(host)
                out += _hostvar_values(hostvars)
        elif key == "hosts" and isinstance(value, list):
            out += [h for h in value if isinstance(h, str)]
        else:
            _walk_tree(value, out)


def _parse_yaml(text):
    try:
        tree = miniyaml.parse(text)
    except miniyaml.YamlError as exc:
        raise DenylistError(f"unsupported or invalid YAML: {exc}") from None
    out = []
    _walk_tree(tree, out)
    return out


def _parse_json(text):
    """Output of `ansible-inventory --list`."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise DenylistError(f"invalid JSON: {getattr(exc, 'msg', 'parse error')}") from None
    if not isinstance(data, dict):
        raise DenylistError("JSON inventory must be an object")
    out = []
    meta = data.get("_meta")
    hostvars = meta.get("hostvars") if isinstance(meta, dict) else None
    if isinstance(hostvars, dict):
        for host, hv in hostvars.items():
            out.append(host)
            out += _hostvar_values(hv)
    for key, group in data.items():
        if key != "_meta" and isinstance(group, dict) and isinstance(group.get("hosts"), list):
            out += [h for h in group["hosts"] if isinstance(h, str)]
    return out


_PARSERS = {"text": _parse_text, "hosts": _parse_hosts, "ini": _parse_ini,
            "yaml": _parse_yaml, "json": _parse_json}


def detect_format(path, text):
    suffix = Path(path).suffix.lower()
    if suffix in (".yml", ".yaml"):
        return "yaml"
    if suffix == ".json" or text.lstrip().startswith("{"):
        return "json"
    if suffix == ".ini":
        return "ini"
    if Path(path).name == "hosts":
        return "hosts"
    first = next(_meaningful(text), (0, ""))[1]
    if first.startswith("["):
        return "ini"
    parts = first.split()
    if len(parts) >= 2 and _is_ip(parts[0].split("%")[0]):
        return "hosts"
    return "text"


def load_denylist(path, fmt="auto"):
    if fmt not in FORMATS:
        raise DenylistError(f"unknown denylist format: {fmt}")
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise DenylistError("denylist file is too large")
        text = data.decode("utf-8")
    except OSError as exc:
        raise DenylistError(f"cannot read denylist: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise DenylistError("denylist is not valid UTF-8") from None
    if fmt == "auto":
        fmt = detect_format(path, text)
    return Denylist(_PARSERS[fmt](text))

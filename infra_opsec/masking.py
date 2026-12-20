"""Hide matched values inside paths and ref names, keeping the rest readable."""
import re

from .detectors import find_all, find_name_domains


def printable(text):
    """A newline or an undecodable byte in a name must not break the report."""
    return "".join(c if c.isprintable() else "?" for c in text)


class Masker:
    def __init__(self, denylist, values=()):
        """values: matched by a generic detector anywhere in this run."""
        self.denylist = denylist
        # A path is relative: "/home/<name>" shows up without its leading slash.
        known = sorted({v.lstrip("/") for v in values}, key=len, reverse=True)
        self._known = re.compile(
            "|".join(map(re.escape, known)), re.IGNORECASE) if known else None

    def __call__(self, text):
        spans = [(m.start, m.end) for m in find_all(text) + find_name_domains(text)]
        if self.denylist:
            spans += [(s, e) for s, e, _ in self.denylist.find(text)]
        if self._known:
            spans += [m.span() for m in self._known.finditer(text)]
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(end, merged[-1][1])
            else:
                merged.append([start, end])
        for start, end in reversed(merged):
            text = text[:start] + "[redacted]" + text[end:]
        return printable(text)

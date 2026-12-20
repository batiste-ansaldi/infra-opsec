"""History scan: everything reachable from the refs that would be published.

Any git failure or missing object raises HistoryError: an incomplete history is
never reported as clean. Error messages carry no git output (it can quote names).
"""
import os
import subprocess

from .gitguard import git_env
from .scanner import (MAX_FILE_BYTES, Finding, Grouped, ScanResult, add_name,
                      detect, excepting, is_binary)

PUBLISHED = ("refs/heads/", "refs/tags/", "refs/remotes/", "refs/notes/")
GITLINK = b"160000"
_DELETED = b"000000"
_SKIPPED_HEADERS = frozenset({"tree", "parent", "object", "type", "gpgsig", "gpgsig-sha256"})


class HistoryError(Exception):
    pass


def decode_name(raw):
    return raw.decode("utf-8", errors="surrogateescape")


class Repo:
    def __init__(self, root):
        self.root = str(root)

    def _command(self, args):
        return ["git", "-C", self.root, *args]

    def run(self, *args, stdin=None, ok=(0,)):
        try:
            proc = subprocess.run(self._command(args), input=stdin, capture_output=True,
                                  env=git_env(), check=False)
        except OSError:
            raise HistoryError("cannot run git") from None
        if proc.returncode not in ok:
            raise HistoryError(f"git {args[0]} failed; the repository cannot be read completely")
        return proc

    def check_root(self, option):
        """Require the root of a non-bare repository; return True if shallow."""
        proc = self.run("rev-parse", "--is-bare-repository", "--is-shallow-repository",
                        ok=(0, 128))
        if proc.returncode:
            raise HistoryError("not a git repository (or git refuses to open it)")
        bare, shallow = proc.stdout.split()
        if bare == b"true":
            raise HistoryError("bare repositories are not supported")
        top = self.run("rev-parse", "--show-toplevel").stdout.rstrip(b"\n")
        if os.path.realpath(os.fsdecode(top)) != os.path.realpath(self.root):
            raise HistoryError(f"{option} needs the repository root")
        return shallow == b"true"

    def check(self):
        """Refuse what cannot be scanned completely."""
        if self.check_root("--history"):
            raise HistoryError("shallow clone: fetch the full history first")
        promisor = self.run("config", "--get-regexp",
                            r"^(remote\..*\.promisor|extensions\.partialclone)$", ok=(0, 1))
        if any(not line.lower().endswith(b" false") for line in promisor.stdout.splitlines()):
            raise HistoryError("partial clone: objects are missing; use a full clone")
        grafts = os.fsdecode(
            self.run("rev-parse", "--git-path", "info/grafts").stdout.rstrip(b"\n"))
        grafts = os.path.join(self.root, grafts)
        if os.path.exists(grafts) and os.path.getsize(grafts):
            raise HistoryError("grafts alter the history: remove .git/info/grafts")

    def refs(self, all_refs):
        """Return ([(name, object id)], number of refs left out)."""
        proc = self.run("for-each-ref", "--format=%(objectname) %(refname)")
        if b"broken ref" in proc.stderr:
            raise HistoryError("broken ref: the history cannot be read completely")
        refs, skipped = [], 0
        for line in proc.stdout.splitlines():
            oid, name = line.split(b" ", 1)
            name = decode_name(name)
            if all_refs or name.startswith(PUBLISHED):
                refs.append((name, oid.decode()))
            else:
                skipped += 1
        head = self.run("rev-parse", "--verify", "-q", "HEAD", ok=(0, 1))
        if head.returncode == 0:
            refs.append(("HEAD", head.stdout.decode().strip()))
        return refs, skipped

    def describe(self, names):
        """[(object id, type, size)] for each name, in order."""
        proc = self.run("cat-file", "--batch-check",
                        stdin="".join(f"{n}\n" for n in names).encode())
        out = []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) != 3:
                raise HistoryError("missing object: the history is incomplete")
            out.append((parts[0].decode(), parts[1].decode(), int(parts[2])))
        if len(out) != len(names):
            raise HistoryError("git cat-file gave a short answer")
        return out

    def reachable(self, tips):
        proc = self.run("rev-list", "--objects", "--stdin",
                        stdin="".join(f"{t}\n" for t in tips).encode())
        # "<id> <path>"; a path holding a newline spills onto lines of its own.
        width = len(tips[0])
        ids = (line.split(b" ", 1)[0] for line in proc.stdout.splitlines())
        return list(dict.fromkeys(
            i.decode() for i in ids
            if len(i) == width and not i.strip(b"0123456789abcdef")))

    def changes(self, commits):
        """Yield (commit, None, None, None) for each commit, oldest first, then
        (commit, mode, blob, path) for each path it added or changed."""
        out = self.run(
            "log", "--stdin", "--topo-order", "--reverse", "--root",
            "--diff-merges=separate", "--raw", "--no-renames", "--no-abbrev",
            "--no-relative", "--ignore-submodules=none", "--no-show-signature", "-z",
            "--format=%x01%H", stdin="".join(f"{c}\n" for c in commits).encode()).stdout
        tokens = iter(out.split(b"\0"))
        commit = None
        for token in tokens:
            token = token.lstrip(b"\n")
            if token.startswith(b"\x01"):
                head, _, token = token[1:].partition(b"\n")
                commit = head.decode()
                yield commit, None, None, None
            if token.startswith(b":"):
                _, mode, _, blob, _ = token.split()
                path = next(tokens)
                if mode != _DELETED:
                    yield commit, mode, blob.decode(), decode_name(path)

    def tree(self, oid):
        """(mode, object id, path) for every entry below a tree."""
        out = self.run("ls-tree", "-r", "-z", "--full-tree", oid).stdout
        for record in out.split(b"\0"):
            if record:
                meta, path = record.split(b"\t", 1)
                mode, _, blob = meta.split()
                yield mode, blob.decode(), decode_name(path)

    def read(self, oids):
        """Yield the raw content of each object through one git process."""
        with subprocess.Popen(self._command(["cat-file", "--batch"]), env=git_env(),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            for oid in oids:
                try:
                    proc.stdin.write(f"{oid}\n".encode())
                    proc.stdin.flush()
                except OSError:
                    raise HistoryError("git cat-file stopped early") from None
                header = proc.stdout.readline().split()
                if len(header) != 3:
                    raise HistoryError("missing object: the history is incomplete")
                size = int(header[2])
                data = proc.stdout.read(size + 1)[:size]
                if len(data) != size:
                    raise HistoryError("git cat-file stopped early")
                yield data


def _metadata(raw):
    """Yield (field, text) for the published text of a commit or a tag."""
    head, _, message = raw.partition(b"\n\n")
    headers = []
    for line in head.split(b"\n"):
        if line.startswith(b" ") and headers:
            headers[-1][1] += b"\n" + line[1:]
        else:
            key, _, value = line.partition(b" ")
            headers.append([key.decode("ascii", "replace"), value])
    encoding = next((v.decode("ascii", "replace") for k, v in headers if k == "encoding"),
                    "utf-8")

    def decode(data):
        try:
            return data.decode(encoding, errors="replace")
        except (LookupError, ValueError):
            return data.decode("utf-8", errors="replace")

    for key, value in headers:
        if key in ("author", "committer", "tagger"):
            name, _, rest = decode(value).partition(" <")
            yield f"{key}-name", name
            yield f"{key}-email", rest.rpartition(">")[0]
        elif key == "mergetag":
            for name, text in _metadata(value):
                yield f"mergetag-{name}", text
        elif key == "tag":
            yield "tag-name", decode(value)
        elif key not in _SKIPPED_HEADERS:
            yield "header", decode(value)
    yield "message", decode(message)


def scan_history(root, denylist=None, allowlist=None, all_refs=False):
    repo = Repo(root)
    repo.check()
    refs, skipped = repo.refs(all_refs)
    result = ScanResult(refs_skipped=skipped)
    grouped = Grouped()

    for name in dict.fromkeys(name for name, _ in refs):
        for _, _, matches in detect(name, denylist):
            for kind, _, value, denied in matches:
                grouped.add(Finding(name, None, kind, value, type="ref"),
                            excepting(allowlist, None, "", value, denied))
    if not refs:
        grouped.into(result)
        return result

    objects = repo.describe(repo.reachable([oid for _, oid in refs]))
    kinds = {oid: kind for oid, kind, _ in objects}
    sizes = {oid: size for oid, _, size in objects}

    # Where each (path, blob) and each path first appeared.
    places, names, commits, gitlinks = {}, {}, {}, set()

    def place(mode, blob, path, **where):
        names.setdefault(path, where)
        if mode == GITLINK:
            gitlinks.add(path)
        else:
            places.setdefault((path, blob), where)

    tips = [oid for oid, kind, _ in objects if kind == "commit"]
    if tips:
        for commit, mode, blob, path in repo.changes(tips):
            commits[commit] = None
            if path is not None:
                place(mode, blob, path, commit=commit)
    # A tag may point straight at a tree or a blob, which no commit leads to.
    peeled = repo.describe([f"{oid}^{{}}" for _, oid in refs])
    for (name, _), (oid, kind, _) in zip(refs, peeled):
        if kind == "tree":
            for mode, blob, path in repo.tree(oid):
                place(mode, blob, path, ref=name)
        elif kind == "blob" and not any(b == oid for _, b in places):
            places[(None, oid)] = {"ref": name}
    attributed = {blob for _, blob in places}
    for oid, kind in kinds.items():
        if kind == "blob" and oid not in attributed:
            places[(None, oid)] = {}

    for path, where in names.items():
        add_name(grouped, path, denylist, allowlist, **where)
    result.submodules = len(gitlinks)

    # Each unique blob is read and run through the detectors once.
    blobs = dict.fromkeys(blob for _, blob in places)
    wanted = []
    for blob in blobs:
        if sizes.get(blob) is None:
            raise HistoryError("an object in the history was not listed by git")
        if sizes[blob] > MAX_FILE_BYTES:
            result.skipped_large += 1
        else:
            wanted.append(blob)
    matched = {}
    for blob, data in zip(wanted, repo.read(wanted)):
        if is_binary(data):
            result.skipped_binary += 1
            continue
        result.files_scanned += 1
        found = detect(data.decode("utf-8", errors="replace"), denylist)
        if found:
            matched[blob] = found
    # The allowlist depends on the path, so it is applied per place.
    for (path, blob), where in places.items():
        for lineno, line, matches in matched.get(blob, ()):
            once = {}
            for kind, _, value, denied in matches:
                once.setdefault((kind, value.lower()), (kind, value, denied))
            for kind, value, denied in once.values():
                entries = excepting(allowlist, path, line, value, denied)
                grouped.add(Finding(path, lineno, kind, value, type="blob",
                                    blob=blob, **where), entries)

    ordered = list(commits) + [o for o, k in kinds.items() if k == "commit" and o not in commits]
    tags = [o for o, k in kinds.items() if k == "tag"]
    result.commits_scanned, result.tags_scanned = len(ordered), len(tags)
    for oid, data in zip(ordered + tags, repo.read(ordered + tags)):
        kind_of = kinds[oid]
        for field, text in _metadata(data):
            for lineno, _, matches in detect(text, denylist):
                for kind, _, value, denied in matches:
                    one_line = field.endswith(("-name", "-email"))
                    grouped.add(
                        Finding(None, None if one_line else lineno, kind, value,
                                type=kind_of, object=oid, field=field),
                        excepting(allowlist, None, "", value, denied))
    grouped.into(result)
    return result

# Measuring false positives

## Result
Measured by the maintainer on 2026-12-20 on 5 public repositories (2271 files):

| | Generic findings |
|---|---|
| Baseline, before the false-positive fixes (commit `2981871`) | 337 |
| After them (commit `3a1bf7b`) | 297 |

The node IP addresses published in one of these repositories were still detected.
The repositories are not named here, because one of them holds real addresses.
The totals can therefore not be reproduced exactly; the method can be applied to
any set of repositories.

297 is the number of findings left, not the number of false positives: it includes
real detections.

## Method
- Shallow clone of each repository (`--depth 1`).
- `--tracked` scan: only the files git lists.
- Generic detectors only: no `--denylist`.
- Count the findings by detector.

Run it from a clone of infra-opsec at the version to measure, with the clones in
directories outside it:

```sh
work=$(mktemp -d)
git clone --depth 1 https://example.com/OWNER/REPOSITORY.git "$work/repo"
python3 -m infra_opsec scan "$work/repo" --tracked --format json > "$work/report.json"
echo "exit $?"   # 0 clean, 1 findings; on 2 the report is empty
python3 - "$work/report.json" <<'PY'
import collections, json, sys
report = json.load(open(sys.argv[1]))
print("files scanned:", report["summary"]["files_scanned"])
print("allowed:", report["summary"]["allowed"])
for name, count in sorted(collections.Counter(
        f["detector"] for f in report["findings"]).items()):
    print(name, count)
PY
```

Add up the results over the repositories. A repository that ships its own
`.infra-opsec-allow.toml` has exceptions applied: check that `allowed` is 0.

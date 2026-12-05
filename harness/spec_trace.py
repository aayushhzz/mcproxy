#!/usr/bin/env python3
"""Gate: keep docs/PLAN.md traceable to docs/SPEC.md and ticked units backed by real tests."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
UNIT = re.compile(r"^- \[( |x)\] (M\d+\.\d+) (.+?) \| reqs: (.+?) \| tests: (.+)$")
REQ = re.compile(r"\b(N?FR-[A-Z]+-\d+)\b")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def code_fns():
    names = set()
    for top in ("crates", "bench", "benches"):
        for d, _, files in os.walk(os.path.join(ROOT, top)):
            if "target" in d.split(os.sep):
                continue
            for fn in files:
                if fn.endswith(".rs"):
                    with open(os.path.join(d, fn), encoding="utf-8") as f:
                        names.update(re.findall(r"\bfn\s+([a-z0-9_]+)", f.read()))
    return names


def main():
    errors = []
    spec = read("docs/SPEC.md")
    # Defined ids: bold FR definitions and NFR table rows.
    defined = set(re.findall(r"\*\*(FR-[A-Z]+-\d+)\*\*", spec)) | set(re.findall(r"^\| (NFR-[A-Z]+-\d+) \|", spec, re.M))
    plan_lines = read("docs/PLAN.md").splitlines()
    units = [m for m in (UNIT.match(line) for line in plan_lines) if m]
    if not units:
        errors.append("no units parsed from docs/PLAN.md")

    claimed, seen_ids, seen_tests = set(), set(), {}
    fns = code_fns()
    for m in units:
        ticked, uid, _title, reqs, tests = m.groups()
        if uid in seen_ids:
            errors.append(f"{uid}: duplicate unit id")
        seen_ids.add(uid)
        for r in REQ.findall(reqs):
            claimed.add(r)
            if r not in defined:
                errors.append(f"{uid}: {r} is not defined in docs/SPEC.md")
        test_names = [t.strip() for t in tests.split(",") if t.strip()]
        if test_names == ["manual"]:
            continue
        for t in test_names:
            if t in seen_tests:
                errors.append(f"{uid}: test {t} already used by {seen_tests[t]}")
            seen_tests[t] = uid
            if ticked == "x" and t not in fns:
                errors.append(f"{uid}: ticked but `fn {t}` not found under crates/ or bench(es)/")

    for r in sorted(defined - claimed):
        errors.append(f"{r}: defined in docs/SPEC.md but claimed by no unit in docs/PLAN.md")

    if len(sys.argv) == 3 and sys.argv[1] == "--require-unit":
        want = sys.argv[2]
        unit = next((m for m in units if m.group(2) == want), None)
        if unit is None and re.fullmatch(r"M\d+\.\d+", want):
            errors.append(f"{want}: no such unit in docs/PLAN.md")
        elif unit is not None and unit.group(1) != "x":
            errors.append(f"{want}: unit not ticked in docs/PLAN.md; finish it (tests named on the unit, checks green) before stopping")

    done = sum(1 for m in units if m.group(1) == "x")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print(f"spec_trace: {len(defined)} requirements traced, {done}/{len(units)} units done")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Check the Sigma versions of the detections.

  python scripts/sigma_check.py          # validate, then print each rule converted to Splunk SPL
  python scripts/sigma_check.py --quiet  # validate only (used in CI)

Checks
  - every detections/det-NNN_*.yml has a sigma/ file with the same name
  - the Sigma file carries the same ATT&CK technique tag as the Splunk rule
  - the whole collection parses and converts with pySigma's Splunk backend
"""
from __future__ import annotations

import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DET_DIR = ROOT / "detections"
SIGMA_DIR = ROOT / "sigma"


def pairing_errors() -> list[str]:
    errors = []
    for det in sorted(DET_DIR.glob("*.yml")):
        sig = SIGMA_DIR / det.name
        if not sig.exists():
            errors.append(f"{det.name}: no Sigma version in sigma/")
            continue
        technique = yaml.safe_load(det.read_text())["technique"].lower()
        tags = {t for doc in yaml.safe_load_all(sig.read_text()) for t in (doc or {}).get("tags", [])}
        if f"attack.{technique}" not in tags:
            errors.append(f"{sig.name}: missing tag attack.{technique}")
    for sig in sorted(SIGMA_DIR.glob("*.yml")):
        if not (DET_DIR / sig.name).exists():
            errors.append(f"{sig.name}: no matching Splunk rule in detections/")
    return errors


def convert() -> list[str]:
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_logsource_pipeline

    collection = SigmaCollection.load_ruleset([str(p) for p in sorted(SIGMA_DIR.glob("*.yml"))])
    backend = SplunkBackend(processing_pipeline=sysmon_pipeline() + windows_logsource_pipeline())
    return backend.convert(collection)


def main(argv) -> int:
    errors = pairing_errors()
    if errors:
        print("\n".join(errors))
        return 1
    queries = convert()
    print(f"{len(list(SIGMA_DIR.glob('*.yml')))} Sigma files valid; {len(queries)} Splunk searches generated.")
    if "--quiet" not in argv:
        for q in queries:
            print("\n" + q)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

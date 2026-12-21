"""Download the raw attack datasets the fixtures are built from.

Reads every fixtures/<technique>/manifest.yaml, downloads each `source` file from
Splunk Attack Data (https://github.com/splunk/attack_data, Apache 2.0) and checks it
against fixtures/sources.sha256, so the fixtures can be rebuilt byte for byte:

    python3 scripts/fetch_datasets.py
    python3 -m lab fixtures build T1003.001

Files go to $LAB_DATASETS, or ../datasets/splunk-attack-data next to the repo. They are
never committed. Files already present with the right checksum are skipped.
"""

from __future__ import annotations

import hashlib
import os
import sys
import urllib.request
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"
CHECKSUMS = FIXTURES / "sources.sha256"
BASE_URL = "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/"


def datasets_dir() -> Path:
    env = os.environ.get("LAB_DATASETS")
    return Path(env) if env else REPO_ROOT.parent / "datasets" / "splunk-attack-data"


def sources() -> list[str]:
    """Every source file named in a fixture manifest, without duplicates."""
    found: list[str] = []
    for manifest in sorted(FIXTURES.glob("*/manifest.yaml")):
        source = yaml.safe_load(manifest.read_text(encoding="utf-8"))["source"]
        for item in source if isinstance(source, list) else [source]:
            if item not in found:
                found.append(item)
    return found


def expected_checksums() -> dict[str, str]:
    sums = {}
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            sums[name] = digest
    return sums


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    target = datasets_dir()
    sums = expected_checksums()
    failed = 0
    for name in sources():
        path = target / name
        want = sums.get(name)
        if want is None:
            print(f"NO CHECKSUM  {name} (add it to fixtures/sources.sha256)")
            failed += 1
            continue
        if path.exists() and sha256(path) == want:
            print(f"ok           {name}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"downloading  {name}")
        urllib.request.urlretrieve(BASE_URL + name, path)
        if sha256(path) != want:
            print(f"MISMATCH     {name}: the upstream file has changed since the fixtures were built")
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

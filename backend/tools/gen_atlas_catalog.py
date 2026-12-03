"""Dev-time generator: build aegis/compliance/data/mitre_atlas.yaml from the official MITRE ATLAS
release file. Fails if any referenced technique ID is absent from the release.

Download the release asset into its own empty directory and run with an isolated interpreter
(the file is untrusted input and is only parsed with yaml.safe_load):

  curl -sfL -o /tmp/atlas/ATLAS-2026.11.yaml \
    https://github.com/mitre-atlas/atlas-data/releases/download/v2026.11/ATLAS-2026.11.yaml
  .venv/bin/python -I tools/gen_atlas_catalog.py /tmp/atlas/ATLAS-2026.11.yaml .
"""
import hashlib
import re
import sys
from pathlib import Path

import yaml

# Extra IDs referenced only by posture checks (kept in sync with aegis/compliance/posture.py).
POSTURE_REFS = {"AML.T0010", "AML.T0010.005"}
ID_RE = re.compile(r"AML\.T\d{4}(?:\.\d{3})?")


def _key(tid: str) -> list:
    return [int(p) for p in re.findall(r"\d+", tid)]


def main() -> None:
    src, backend = Path(sys.argv[1]), Path(sys.argv[2])
    data_dir = backend / "aegis" / "compliance" / "data"
    raw = src.read_bytes()
    atlas = yaml.safe_load(raw)
    version = atlas["collection"]["version"]
    techniques = atlas["techniques"]

    refs = set(POSTURE_REFS)
    for name in ("threat_mapping.yaml", "attack_intent.yaml"):
        refs.update(ID_RE.findall((data_dir / name).read_text()))

    missing = sorted(r for r in refs if r not in techniques)
    if missing:
        sys.exit(f"Referenced ATLAS IDs absent from release {version}: {missing}")

    with_parents = set(refs)
    for r in refs:
        if "." in r[len("AML.T"):]:
            parent = r.rsplit(".", 1)[0]
            if parent not in techniques:
                sys.exit(f"parent {parent} of {r} absent from release")
            with_parents.add(parent)

    controls = []
    for tid in sorted(with_parents, key=_key):
        entry = {"id": tid, "title": techniques[tid]["name"],
                 "source_url": f"https://atlas.mitre.org/techniques/{tid}"}
        if "." in tid[len("AML.T"):]:
            entry["parent"] = tid.rsplit(".", 1)[0]
        controls.append(entry)

    doc = {
        "standard": "mitre_atlas",
        "name": "MITRE ATLAS (Adversarial Threat Landscape for AI Systems)",
        "version": str(version),
        "kind": "threat",
        "source_url": f"https://github.com/mitre-atlas/atlas-data/releases/tag/v{version}",
        "retrieved": "2026-12-03",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "note": ("Subset: only techniques AegisAgent maps to (plus their parent techniques). "
                 "Technique names copied verbatim from the official ATLAS data release. "
                 "ATLAS data: Copyright 2021-2026 MITRE, licensed under the Apache License 2.0."),
        "controls": controls,
    }
    header = ("# GENERATED from the official MITRE ATLAS data release; do not hand-edit IDs or names.\n"
              "# Regenerate with backend/tools/gen_atlas_catalog.py when the mapping references a new technique.\n")
    out = data_dir / "mitre_atlas.yaml"
    out.write_text(header + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=110))
    print(f"wrote {out} : {len(controls)} techniques ({len(refs)} referenced), ATLAS {version}")


if __name__ == "__main__":
    main()

"""Write serve/technique_map.json (ATT&CK ID -> STIX ID) for the model's features.

Run once from the repo root. The output is committed, so the API does not need
the raw STIX file.
"""
import json
from pathlib import Path

objects = json.loads(Path("data/raw/enterprise-attack-19.2.json").read_text(encoding="utf-8"))["objects"]
features = set(json.loads(Path("results/champion/metadata.json").read_text(encoding="utf-8"))["features"])

mapping = {ref["external_id"]: o["id"]
           for o in objects if o["id"] in features
           for ref in o.get("external_references", [])
           if ref.get("source_name") == "mitre-attack"}
if len(mapping) != len(features):
    raise SystemExit(f"ERROR: mapped {len(mapping)} of {len(features)} features")
Path("serve/technique_map.json").write_text(json.dumps(mapping, indent=1, sort_keys=True), encoding="utf-8")
print(f"Wrote {len(mapping)} techniques to serve/technique_map.json")

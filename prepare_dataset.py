"""Validate the feature table and build the modelling table for Tier 1.

Reads:  data/features/features.csv, data/processed/actors.csv
Writes: data/features/model_table.csv

Steps (all label-free or row-level, so safe to run before the CV split):
1. Validate schema: required columns, binary technique values, no missing
   values, no duplicate actors, allowed category values.
2. Keep active actors only (drop revoked/deprecated).
3. Drop actors with 0 documented techniques.
4. Merge Hacktivist into Other/Unknown (too few for 5-fold stratification).
5. Report identical technique profiles and final class counts.

Any failed check stops the pipeline with a non-zero exit code.
Feature filtering (e.g. minimum technique frequency) is NOT done here:
it must be fitted inside each training fold to avoid leakage.
"""
import sys
from pathlib import Path

import pandas as pd

FEATURES = Path("data/features/features.csv")
ACTORS = Path("data/processed/actors.csv")
OUTPUT = Path("data/features/model_table.csv")

TECH_PREFIX = "attack-pattern--"
META_COLS = ["group_id", "group_name", "group_type", "target_category"]
ALLOWED = {"Nation-State", "Cybercriminal", "Other/Unknown", "Hacktivist"}
N_SPLITS = 5  # each class needs at least this many actors


def fail(msg):
    sys.exit(f"ERROR: {msg}")


for path in (FEATURES, ACTORS):
    if not path.exists():
        fail(f"{path} not found. Run transform_data.py first.")

df = pd.read_csv(FEATURES)
actors = pd.read_csv(ACTORS)

# 1. Schema validation
missing_cols = [c for c in META_COLS if c not in df.columns]
if missing_cols:
    fail(f"features.csv is missing columns: {missing_cols}")

tech_cols = [c for c in df.columns if c.startswith(TECH_PREFIX)]
other_cols = set(df.columns) - set(tech_cols) - set(META_COLS)
if not tech_cols:
    fail("no technique columns found")
if other_cols:
    fail(f"unexpected columns in features.csv: {sorted(other_cols)}")
if df.isna().any().any():
    fail("features.csv contains missing values")
if not df[tech_cols].isin([0, 1]).all().all():
    fail("technique columns contain values other than 0/1")
if df["group_id"].duplicated().any():
    fail("duplicate group_id values in features.csv")
bad_cats = set(df["target_category"]) - ALLOWED
if bad_cats:
    fail(f"unexpected target_category values: {sorted(bad_cats)}")
print(f"Schema OK: {len(df)} rows, {len(tech_cols)} binary technique columns.")

# 2. Active actors only
retired = actors["revoked"].astype(str).eq("True") | actors["deprecated"].astype(str).eq("True")
unknown_ids = set(df["group_id"]) - set(actors["id"])
if unknown_ids:
    fail(f"{len(unknown_ids)} group_ids in features.csv not found in actors.csv")
active_ids = set(actors.loc[~retired, "id"])
df = df[df["group_id"].isin(active_ids)].copy()
print(f"Active actors: {len(df)} ({int(retired.sum())} retired excluded).")

# 3. Drop actors with no techniques
n_tech = df[tech_cols].sum(axis=1)
empty = df.loc[n_tech == 0, "group_name"].tolist()
df = df[n_tech > 0].copy()
print(f"Dropped {len(empty)} actors with 0 techniques: {empty}")

# 4. Merge Hacktivist into Other/Unknown
n_merged = int(df["target_category"].eq("Hacktivist").sum())
df["target_category"] = df["target_category"].replace("Hacktivist", "Other/Unknown")
print(f"Merged {n_merged} Hacktivist actors into Other/Unknown.")

# 5. Identical profiles (re-check from Milestone 2 EDA)
dup = df[df.duplicated(subset=tech_cols, keep=False)]
print(f"Actors sharing an identical technique profile: {len(dup)}")
for _, grp in dup.groupby(tech_cols, sort=False):
    print("  -", ", ".join(f"{n} ({c})" for n, c in zip(grp["group_name"], grp["target_category"])))

counts = df["target_category"].value_counts()
if counts.min() < N_SPLITS:
    fail(f"class '{counts.idxmin()}' has {counts.min()} actors; need >= {N_SPLITS}")

attack_ids = actors.set_index("id")["attack_id"]
df.insert(1, "attack_id", df["group_id"].map(attack_ids))
df = df.drop(columns=["group_type"])
df.to_csv(OUTPUT, index=False)

print(f"\nWrote {OUTPUT}: {len(df)} actors, {len(tech_cols)} technique columns.")
print(counts.to_string())

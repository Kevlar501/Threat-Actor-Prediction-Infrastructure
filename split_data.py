"""Assign each actor in model_table.csv to one of 5 cross-validation folds.

Reads:  data/features/model_table.csv
Writes: data/features/folds.csv  (group_id, attack_id, target_category, fold)

Method: StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
stratified by target_category. 
Grouping by group_id is enforced by the overlap check below; 
StratifiedGroupKFold's greedy algorithm gave uneven folds with one row per actor 
(Nation-State 13–23 per fold), so exact stratification is used.

The fold assignment is saved so every model is evaluated on exactly the
same folds. Any failed check stops the pipeline with a non-zero exit code.
"""
import sys
from pathlib import Path

import pandas as pd
from sklearn.model_selection import StratifiedKFold

MODEL_TABLE = Path("data/features/model_table.csv")
OUTPUT = Path("data/features/folds.csv")
N_SPLITS = 5
SEED = 42


def fail(msg):
    sys.exit(f"ERROR: {msg}")


if not MODEL_TABLE.exists():
    fail(f"{MODEL_TABLE} not found. Run prepare_dataset.py first.")

df = pd.read_csv(MODEL_TABLE)
y = df["target_category"]
groups = df["group_id"]

cv = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=SEED)
df["fold"] = -1
for fold, (train_idx, test_idx) in enumerate(cv.split(df, y)):
    overlap = set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])
    if overlap:
        fail(f"fold {fold}: {len(overlap)} actors in both train and test")
    df.loc[df.index[test_idx], "fold"] = fold

if (df["fold"] < 0).any():
    fail("some actors were not assigned to a test fold")
if df.groupby("group_id")["fold"].nunique().max() > 1:
    fail("an actor appears in more than one test fold")

spread = pd.crosstab(df["fold"], y).agg(lambda c: c.max() - c.min())
if spread.max() > 1:
    fail(f"folds not stratified: a class varies by {spread.max()} actors across folds")

out = df[["group_id", "attack_id", "target_category", "fold"]]
out.to_csv(OUTPUT, index=False)

print(f"Leakage check passed: no actor in both train and test in any fold.")
print(f"Wrote {OUTPUT}: {len(out)} actors in {N_SPLITS} folds (random_state={SEED}).\n")
print("Test-fold class counts:")
print(pd.crosstab(out["fold"], out["target_category"], margins=True).to_string())

"""Apply the Milestone 3 Tier 1 labelling rule to the flagged labels.

Rule (MITRE description text only, no outside knowledge):
- Nation-State: the text states or suspects a link to a government or state
  sponsor, OR describes espionage/sabotage against government, diplomatic,
  defence or critical-infrastructure targets.
- Cybercriminal: a financial motive is stated (theft, ransomware, extortion,
  BEC) and there is no state link.
- Other/Unknown: everything else (origin only, unclear motive,
  hacktivist/ideological, corporate espionage).

Safe to re-run: rows already updated by this script are skipped.
Stops with an error if any listed ID is not in the labels file.
"""
import sys
from pathlib import Path

import pandas as pd

PATH = Path("data/processed/actor_categories.csv")
TAG = "M3 rule"

TO_OTHER = ["G0002", "G0011", "G0023", "G0039", "G0062", "G1009", "G1012"]
TO_NATION_STATE = ["G0038", "G0117", "G1005"]
# Judgement calls, resolved against the MITRE group descriptions:
TO_NS_BY_TARGETING = ["G0090", "G0099"]  # WIRTE, APT-C-36: clause (b)
CONFIRMED_OTHER = ["G0043", "G0044"]  # Group5, Winnti: no gov link or gov targets
STILL_FLAGGED = []

df = pd.read_csv(PATH, dtype=str, keep_default_na=False)

missing = set(TO_OTHER + TO_NATION_STATE + TO_NS_BY_TARGETING
              + CONFIRMED_OTHER + STILL_FLAGGED) - set(df["attack_id"])
if missing:
    sys.exit(f"ERROR: IDs not found in {PATH}: {sorted(missing)}")

before = df["target_category"].value_counts()
not_done = ~df["source_note"].str.contains(TAG, regex=False)

m = df["attack_id"].isin(TO_OTHER) & not_done
df.loc[m, ["target_category", "attribution_status", "state_linked"]] = [
    "Other/Unknown", "not_applicable", "False"]
df.loc[m, "source_note"] += f" | {TAG}: origin only; no state link or state-type targeting"

m = df["attack_id"].isin(TO_NATION_STATE) & not_done
df.loc[m, ["target_category", "state_linked"]] = ["Nation-State", "True"]
df.loc[m, "source_note"] += f" | {TAG}: suspected government link"

m = df["attack_id"].isin(TO_NS_BY_TARGETING) & not_done
df.loc[m, "target_category"] = "Nation-State"
df.loc[m, "source_note"] += (f" | {TAG}: inferred from espionage against "
                             "government/diplomatic/military targets")
df.loc[df["attack_id"].eq("G0099") & not_done, "secondary_category"] = "Cybercriminal"

m = df["attack_id"].isin(CONFIRMED_OTHER) & not_done
df.loc[m, "source_note"] += f" | {TAG}: confirmed; no government link or government targets"

clear = df["needs_review"].eq("yes") & ~df["attack_id"].isin(STILL_FLAGGED)
df.loc[clear, "needs_review"] = ""

df.to_csv(PATH, index=False)

after = df["target_category"].value_counts()
print(pd.DataFrame({"before": before, "after": after}).fillna(0).astype(int))
print("Still flagged:", df.loc[df["needs_review"].eq("yes"), "attack_id"].tolist())

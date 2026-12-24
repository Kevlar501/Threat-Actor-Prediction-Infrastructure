"""Tier 2 (secondary task): which specific actor matches a set of techniques?

A similarity search over actor profiles, not a trained classifier. It can only
return actors it already knows.

Test A, partial profiles: show k of an actor's techniques and rank all actors.
  The full profile stays searchable, so this measures how identifiable actors
  are from a few techniques, not performance on new behaviour.
Test B, real campaigns: rank actors for each ATT&CK campaign that MITRE
  attributes to one of them. Actor profiles may already include some campaign
  techniques, so the share already documented is reported too.

Reads:  data/features/model_table.csv, data/raw/enterprise-attack-19.2.json
Writes: results/tier2_summary.csv, results/tier2_campaigns.csv, MLflow run
"""
import json
from pathlib import Path

import mlflow
import numpy as np
import pandas as pd

MODEL_TABLE = Path("data/features/model_table.csv")
STIX = Path("data/raw/enterprise-attack-19.2.json")
RESULTS = Path("results")
SEED = 42
REPEATS = 20
K_SHOWN = [3, 5, 10]      # techniques observed in test A
MIN_TECHNIQUES = 10       # actors tested in test A
TOP = [1, 3, 5]
METHODS = ["jaccard", "cosine", "idf_cosine", "most_documented"]


def scores(method, q, X, idf):
    """Similarity of one query vector to every actor (higher is closer)."""
    size = X.sum(axis=1)
    if method == "most_documented":   # baseline: ignores the query
        return size.astype(float)
    if method == "idf_cosine":        # rare techniques count for more
        q, X = q * idf, X * idf
    shared = X @ q
    if method == "jaccard":
        return shared / (size + q.sum() - shared)
    return shared / (np.linalg.norm(X, axis=1) * np.linalg.norm(q))


def best_rank(s, targets, rng):
    """Position (1 = first) of the best-placed correct actor; ties broken at random."""
    order = np.lexsort((rng.random(len(s)), -s))
    return int(np.flatnonzero(np.isin(order, targets))[0]) + 1


def summarise(test, method, ranks):
    ranks = np.asarray(ranks)
    return {"test": test, "method": method, "queries": len(ranks),
            **{f"top{k}": round(float((ranks <= k).mean()), 3) for k in TOP},
            "mrr": round(float((1 / ranks).mean()), 3)}


def main():
    df = pd.read_csv(MODEL_TABLE)
    tech = [c for c in df.columns if c.startswith("attack-pattern--")]
    X = df[tech].to_numpy(dtype=float)
    n = len(df)
    idf = np.log(n / np.maximum(X.sum(axis=0), 1))
    rows = []

    eligible = np.flatnonzero(X.sum(axis=1) >= MIN_TECHNIQUES)
    print(f"Test A: {len(eligible)} of {n} actors have >= {MIN_TECHNIQUES} techniques.")
    for k in K_SHOWN:
        rng = np.random.default_rng(SEED)
        queries = []
        for _ in range(REPEATS):
            for a in eligible:
                q = np.zeros(len(tech))
                q[rng.choice(np.flatnonzero(X[a]), k, replace=False)] = 1
                queries.append((q, a))
        for method in METHODS:
            tie_rng = np.random.default_rng(SEED)
            ranks = [best_rank(scores(method, q, X, idf), [a], tie_rng) for q, a in queries]
            rows.append(summarise(f"{k}_techniques", method, ranks))

    objects = json.loads(STIX.read_text(encoding="utf-8"))["objects"]
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    rel = [o for o in live if o["type"] == "relationship"]
    actor_row = {g: i for i, g in enumerate(df["group_id"])}
    column = {t: i for i, t in enumerate(tech)}
    attributed, uses = {}, {}
    for r in rel:
        if r["relationship_type"] == "attributed-to" and r["target_ref"] in actor_row:
            attributed.setdefault(r["source_ref"], []).append(actor_row[r["target_ref"]])
        elif r["relationship_type"] == "uses" and r["target_ref"] in column:
            uses.setdefault(r["source_ref"], set()).add(column[r["target_ref"]])

    campaigns = sorted((o for o in live if o["type"] == "campaign"
                        and o["id"] in attributed and uses.get(o["id"])),
                       key=lambda o: o["name"])
    print(f"Test B: {len(campaigns)} attributed campaigns.")
    detail = []
    ranks = {m: [] for m in METHODS}
    tie_rng = np.random.default_rng(SEED)
    for c in campaigns:
        q = np.zeros(len(tech))
        q[list(uses[c["id"]])] = 1
        targets = attributed[c["id"]]
        row = {"campaign": c["name"],
               "actors": "; ".join(df["group_name"].iloc[targets]),
               "techniques": int(q.sum()),
               "share_already_in_profile": round(float((X[targets].max(axis=0) @ q) / q.sum()), 3)}
        for m in METHODS:
            s = scores(m, q, X, idf)
            ranks[m].append(best_rank(s, targets, tie_rng))
            row[f"rank_{m}"] = ranks[m][-1]
            if m == "idf_cosine":
                row["top_match"] = df["group_name"].iloc[int(s.argmax())]
        detail.append(row)
    rows += [summarise("campaigns", m, ranks[m]) for m in METHODS]
    rows.append({"test": "all", "method": "random_guess", "queries": 0,
                 **{f"top{k}": round(k / n, 3) for k in TOP},
                 "mrr": round(float(np.mean(1 / np.arange(1, n + 1))), 3)})

    RESULTS.mkdir(exist_ok=True)
    summary = pd.DataFrame(rows)
    summary.to_csv(RESULTS / "tier2_summary.csv", index=False)
    detail = pd.DataFrame(detail)
    detail.to_csv(RESULTS / "tier2_campaigns.csv", index=False)

    mlflow.set_tracking_uri("sqlite:///mlflow.db")
    mlflow.set_experiment("tier2-profile-matching")
    with mlflow.start_run(run_name="similarity_search"):
        mlflow.log_params({"seed": SEED, "repeats": REPEATS, "k_shown": str(K_SHOWN),
                           "min_techniques": MIN_TECHNIQUES, "candidates": n})
        for r in rows:
            mlflow.log_metrics({f"{r['test']}.{r['method']}.{m}": r[m]
                                for m in ["top1", "top3", "top5", "mrr"]})
        mlflow.log_artifact(str(RESULTS / "tier2_summary.csv"))
        mlflow.log_artifact(str(RESULTS / "tier2_campaigns.csv"))

    print(summary.to_string(index=False))
    print(f"\nCampaign techniques already in the actor's profile (mean): "
          f"{detail['share_already_in_profile'].mean():.0%}")


if __name__ == "__main__":
    main()

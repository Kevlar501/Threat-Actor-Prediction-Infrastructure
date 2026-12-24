"""Retrain the Tier 1 model with unattributed ATT&CK campaigns and manage versions.

Run from the repo root:  python <path>/retrain.py
Roll back the champion:  python <path>/retrain.py --rollback

Reads:  data/features/model_table.csv, data/features/folds.csv,
        data/extended/campaign_labels.csv, data/raw/enterprise-attack-19.2.json
Writes: results/retrain_*.csv, results/champion/ (model and metadata for serving),
        MLflow runs and registry versions in mlflow.db

v1 = 172 actors. v2 = 172 actors + labelled campaigns.
Both use the same outer folds, inner splits and search grid. Campaigns are only
ever added to training data, never to inner validation or outer test data.
Promotion rule (fixed before the first run): v2 becomes champion only if its mean
macro-F1 is at least equal to v1's.
"""
import json
import sys
from pathlib import Path

import joblib
import mlflow
import mlflow.sklearn
import numpy as np
import pandas as pd
import sklearn
from mlflow import MlflowClient
from sklearn.base import clone
from sklearn.model_selection import GridSearchCV, StratifiedKFold

import model_utils
from train import (CLASSES, FOLDS, INNER_SPLITS, MODEL_TABLE, N_JOBS, RESULTS, SCORING, SEED,
                   TECH_PREFIX, TRACKING_URI, compute_tags, fold_metrics, model_specs)

LABELS = Path("data/extended/campaign_labels.csv")
STIX = Path("data/raw/enterprise-attack-19.2.json")
CHAMPION_DIR = RESULTS / "champion"
EXPERIMENT = "tier1-retraining"
REGISTRY = "tier1-actor-category"
MODEL = "logistic_regression"


def fail(msg):
    sys.exit(f"ERROR: {msg}")


def export_champion(tech):
    """Copy the champion from the registry to the files the inference service loads."""
    version = MlflowClient().get_model_version_by_alias(REGISTRY, "champion")
    model = mlflow.sklearn.load_model(f"models:/{REGISTRY}@champion")
    CHAMPION_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, CHAMPION_DIR / "model.joblib")
    meta = {"registry_name": REGISTRY, "version": str(version.version),
            "training_data": version.tags.get("training_data"),
            "sklearn": sklearn.__version__, "classes": [str(c) for c in model.classes_],
            "features": tech}
    (CHAMPION_DIR / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Champion is version {version.version} ({meta['training_data']}); "
          f"exported to {CHAMPION_DIR}")


def rollback():
    client = MlflowClient()
    aliases = client.get_registered_model(REGISTRY).aliases
    if "previous" not in aliases or aliases["previous"] == aliases.get("champion"):
        fail("there is no previous version to roll back to")
    client.set_registered_model_alias(REGISTRY, "champion", aliases["previous"])
    meta = json.loads((CHAMPION_DIR / "metadata.json").read_text(encoding="utf-8"))
    export_champion(meta["features"])


def campaign_features(tech, actor_ids, X_actors):
    """Build campaign rows from STIX, using the same columns as the actor table."""
    objects = json.loads(STIX.read_text(encoding="utf-8"))["objects"]
    live = [o for o in objects
            if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    techniques = {o["id"] for o in live if o["type"] == "attack-pattern"}
    uses = {}
    for r in live:
        if (r["type"] == "relationship" and r["relationship_type"] == "uses"
                and r["target_ref"] in techniques):
            uses.setdefault(r["source_ref"], set()).add(r["target_ref"])

    def vector(source):
        used = uses.get(source, set())
        return np.array([int(t in used) for t in tech])

    # Check: rebuilding the actors this way must give the saved feature table.
    differing = sum(not np.array_equal(vector(a), row) for a, row in zip(actor_ids, X_actors))
    if differing:
        fail(f"{differing} actors differ from model_table.csv; "
             "campaign features would not match transform_data.py")

    labels = pd.read_csv(LABELS)
    if labels["name"].duplicated().any() or not set(labels["label"]) <= set(CLASSES):
        fail("campaign_labels.csv has duplicate names or unknown labels")
    ids = {o["name"]: o["id"] for o in live if o["type"] == "campaign"}
    missing = sorted(set(labels["name"]) - set(ids))
    if missing:
        fail(f"campaigns not found in STIX: {missing}")

    rows = np.array([vector(ids[n]) for n in labels["name"]])
    labels["n_techniques"] = rows.sum(axis=1)
    labels["n_unmapped"] = [len(uses.get(ids[n], set()) - set(tech)) for n in labels["name"]]
    if (labels["n_techniques"] == 0).any():
        fail("a campaign has no techniques in the feature columns")
    return labels, rows


def fit(X_actors, y_actors, X_extra, y_extra):
    """Grid search in which extra rows join training splits but never validation."""
    est, grid = model_specs()[MODEL]
    X = np.vstack([X_actors, X_extra])
    y = np.concatenate([y_actors, y_extra])
    extra = np.arange(len(y_actors), len(y))
    inner = StratifiedKFold(INNER_SPLITS, shuffle=True, random_state=SEED)
    splits = [(np.concatenate([tr, extra]), va) for tr, va in inner.split(X_actors, y_actors)]
    search = GridSearchCV(clone(est), grid, scoring=SCORING, cv=splits, n_jobs=N_JOBS)
    return search.fit(X, y)


def main():
    mlflow.set_tracking_uri(TRACKING_URI)
    if "--promote" in sys.argv:
        MlflowClient().set_registered_model_alias(REGISTRY, "champion", sys.argv[-1])
        export_champion(json.loads((CHAMPION_DIR / "metadata.json").read_text(encoding="utf-8"))["features"])
        return
    if "--rollback" in sys.argv:
        rollback()
        return

    for p in (MODEL_TABLE, FOLDS, LABELS, STIX):
        if not p.exists():
            fail(f"{p} not found")
    RESULTS.mkdir(exist_ok=True)
    df = pd.read_csv(MODEL_TABLE).merge(pd.read_csv(FOLDS)[["group_id", "fold"]],
                                        on="group_id", how="left", validate="one_to_one")
    if df["fold"].isna().any():
        fail("some actors have no fold in folds.csv")
    tech = [c for c in df.columns if c.startswith(TECH_PREFIX)]
    X, y = df[tech].to_numpy(), df["target_category"].to_numpy()
    folds = df["fold"].astype(int).to_numpy()

    labels, C = campaign_features(tech, df["group_id"], X)
    y_c = labels["label"].to_numpy()
    print(f"{len(y)} actors, {len(y_c)} campaigns: {labels['label'].value_counts().to_dict()}")

    # Overlap evidence: most similar actor (Jaccard) for each campaign.
    shared = C @ X.T
    similarity = shared / (C.sum(axis=1)[:, None] + X.sum(axis=1)[None, :] - shared)
    labels["nearest_actor"] = df["group_name"].to_numpy()[similarity.argmax(axis=1)]
    labels["jaccard"] = similarity.max(axis=1).round(3)
    labels.to_csv(RESULTS / "retrain_campaigns.csv", index=False)

    versions = {"v1": (C[:0], y_c[:0], f"{len(y)} actors"),
                "v2": (C, y_c, f"{len(y)} actors + {len(y_c)} campaigns")}
    mlflow.set_experiment(EXPERIMENT)
    preds = df[["group_id", "group_name", "fold", "target_category"]].copy()
    rows, means, registered = [], {}, {}

    for name, (X_extra, y_extra, description) in versions.items():
        print(f"\n== {name}: {description} ==")
        oof = np.empty(len(y), dtype=object)
        with mlflow.start_run(run_name=name):
            mlflow.set_tags({**compute_tags(), "training_data": description})
            mlflow.log_artifact(str(LABELS))
            for k in sorted(np.unique(folds)):
                tr, te = folds != k, folds == k
                search = fit(X[tr], y[tr], X_extra, y_extra)
                oof[te] = search.predict(X[te])
                m = fold_metrics(y[te], oof[te])
                with mlflow.start_run(run_name=f"{name}_fold{k}", nested=True):
                    mlflow.log_params({"fold": int(k), **search.best_params_})
                    mlflow.log_metrics(m)
                rows.append({"version": name, "fold": int(k), **m})
                print(f"  fold {k}: macro-F1 {m['macro_f1']:.3f}")
            res = pd.DataFrame([r for r in rows if r["version"] == name])
            means[name] = res["macro_f1"].mean()
            mlflow.log_metrics({"macro_f1_mean": means[name],
                                "macro_f1_std": res["macro_f1"].std()})

            final = fit(X, y, X_extra, y_extra)
            mlflow.log_params({"model": MODEL, **final.best_params_})
            info = mlflow.sklearn.log_model(
                final.best_estimator_, name="model", registered_model_name=REGISTRY,
                serialization_format="cloudpickle", code_paths=[model_utils.__file__],
                pip_requirements=[f"scikit-learn=={sklearn.__version__}",
                                  f"numpy=={np.__version__}"])
        registered[name] = info.registered_model_version
        client = MlflowClient()
        client.set_model_version_tag(REGISTRY, registered[name], "training_data", description)
        client.set_model_version_tag(REGISTRY, registered[name], "macro_f1_mean",
                                     f"{means[name]:.4f}")
        preds[f"pred_{name}"] = oof

    folds_res = pd.DataFrame(rows)
    folds_res.to_csv(RESULTS / "retrain_folds.csv", index=False)
    summary = folds_res.drop(columns="fold").groupby("version").mean()
    summary["macro_f1_std"] = folds_res.groupby("version")["macro_f1"].std()
    summary.to_csv(RESULTS / "retrain_summary.csv")
    preds.to_csv(RESULTS / "retrain_predictions.csv", index=False)

    show = ["macro_f1", "macro_f1_std", "accuracy"] + [c for c in summary if c.startswith("recall_")]
    print("\n=== v1 vs v2 (mean over 5 outer folds) ===")
    print(summary[show].T.round(3).to_string())
    by_fold = folds_res.pivot(index="fold", columns="version", values="macro_f1")
    print("Per-fold change (v2 - v1):", (by_fold["v2"] - by_fold["v1"]).round(3).tolist())
    changed = preds["pred_v1"] != preds["pred_v2"]
    fixed = (changed & (preds["pred_v2"] == preds["target_category"])).sum()
    broken = (changed & (preds["pred_v1"] == preds["target_category"])).sum()
    print(f"Predictions changed: {changed.sum()} (newly right {fixed}, newly wrong {broken})")

    client = MlflowClient()
    client.set_registered_model_alias(REGISTRY, "champion", registered["v1"])
    client.set_registered_model_alias(REGISTRY, "previous", registered["v1"])
    promoted = means["v2"] >= means["v1"]
    if promoted:
        client.set_registered_model_alias(REGISTRY, "champion", registered["v2"])
    print(f"v2 {'PROMOTED' if promoted else 'NOT promoted'}: "
          f"{means['v2']:.3f} vs {means['v1']:.3f}")
    export_champion(tech)


if __name__ == "__main__":
    main()

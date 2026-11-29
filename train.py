"""Tier 1 training: nested cross-validation with MLflow experiment tracking.

Reads:  data/features/model_table.csv, data/features/folds.csv
Writes: results/summary.csv          one row per model (mean/std across outer folds)
        results/fold_results.csv     one row per model per outer fold
        results/oof_predictions.csv  out-of-fold prediction for every actor, per model
        results/confusion_<model>.png
        results/final_model.joblib   best model type refitted on all 172 actors
        MLflow store (mlflow.db, ignored by Git): view with `mlflow ui --backend-store-uri sqlite:///mlflow.db`

Design
- Outer loop: the 5 saved folds in folds.csv. Test actors are used only for scoring.
- Inner loop: GridSearchCV with StratifiedKFold(3) on the 4 training folds only,
  scoring macro-F1. No test-fold data is seen during hyperparameter selection.
- Feature filtering (MinFrequency) sits inside each Pipeline, so it is fitted on
  training data only.
- Models: majority-class baseline, technique-count baseline (confound check),
  logistic regression, random forest, Bernoulli naive Bayes.
- CPU only; n_jobs=-1 parallelises the grid search across cores.
"""
import json
import os
import platform
import sys
import time
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import mlflow
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             balanced_accuracy_score, f1_score,
                             precision_recall_fscore_support)
from sklearn.model_selection import GridSearchCV, ParameterGrid, StratifiedKFold
from sklearn.naive_bayes import BernoulliNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer

from model_utils import MinFrequency, technique_count

# ---- Configuration ----
SEED = 42
INNER_SPLITS = 3
SCORING = "f1_macro"
N_JOBS = -1
MODEL_TABLE = Path("data/features/model_table.csv")
FOLDS = Path("data/features/folds.csv")
RESULTS = Path("results")
TRACKING_URI = "sqlite:///mlflow.db"
EXPERIMENT = "tier1-actor-category"
TECH_PREFIX = "attack-pattern--"
CLASSES = ["Nation-State", "Cybercriminal", "Other/Unknown"]
KEYS = {c: c.lower().replace("/", "_").replace("-", "_") for c in CLASSES}
BASELINES = {"majority_baseline", "count_baseline"}


def model_specs():
    """(estimator, hyperparameter grid) for each model."""
    lr = LogisticRegression(class_weight="balanced", solver="saga",
                            max_iter=5000, random_state=SEED)
    rf = RandomForestClassifier(class_weight="balanced", random_state=SEED, n_jobs=1)
    return {
        "majority_baseline": (DummyClassifier(strategy="most_frequent"), {}),
        "count_baseline": (
            Pipeline([("count", FunctionTransformer(technique_count)),
                      ("clf", LogisticRegression(class_weight="balanced", max_iter=1000))]),
            {"clf__C": [0.01, 0.1, 1, 10, 100]}),
        "logistic_regression": (
            Pipeline([("minfreq", MinFrequency()), ("clf", lr)]),
            {"minfreq__min_count": [1, 2, 3, 5],
             "clf__C": [0.01, 0.1, 1, 10, 100],
             "clf__penalty": ["l1", "l2"]}),
        "random_forest": (
            Pipeline([("minfreq", MinFrequency()), ("clf", rf)]),
            {"minfreq__min_count": [1, 2, 5],
             "clf__n_estimators": [100, 300],
             "clf__max_depth": [None, 10, 20],
             "clf__min_samples_leaf": [1, 3],
             "clf__max_features": ["sqrt", "log2"]}),
        "bernoulli_nb": (
            Pipeline([("minfreq", MinFrequency()), ("clf", BernoulliNB())]),
            {"minfreq__min_count": [1, 2, 3, 5],
             "clf__alpha": [0.01, 0.1, 0.5, 1.0]}),
    }


def fail(msg):
    sys.exit(f"ERROR: {msg}")


def compute_tags():
    return {"cpu": platform.processor() or "unknown", "cpu_count": str(os.cpu_count()),
            "os": platform.platform(), "python": platform.python_version(),
            "sklearn": sklearn.__version__, "n_jobs": str(N_JOBS), "device": "CPU only"}


def make_search(est, grid):
    if not grid:
        return clone(est)
    inner = StratifiedKFold(INNER_SPLITS, shuffle=True, random_state=SEED)
    return GridSearchCV(clone(est), grid, scoring=SCORING, cv=inner, n_jobs=N_JOBS)


def fold_metrics(y_true, y_pred):
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, labels=CLASSES, zero_division=0)
    m = {"macro_f1": f1_score(y_true, y_pred, average="macro", zero_division=0),
         "accuracy": accuracy_score(y_true, y_pred),
         "balanced_accuracy": balanced_accuracy_score(y_true, y_pred)}
    for i, c in enumerate(CLASSES):
        m[f"precision_{KEYS[c]}"] = p[i]
        m[f"recall_{KEYS[c]}"] = r[i]
        m[f"f1_{KEYS[c]}"] = f[i]
    return m


def evaluate(name, est, grid, X, y, folds):
    """Nested CV for one model; logs a parent MLflow run with one child run per fold."""
    rows = []
    oof = np.empty(len(y), dtype=object)
    with mlflow.start_run(run_name=name):
        mlflow.set_tags(compute_tags())
        mlflow.log_params({"model": name, "n_configs": len(ParameterGrid(grid)) if grid else 1,
                           "search": "grid" if grid else "none",
                           "inner_cv": f"StratifiedKFold({INNER_SPLITS}, shuffle, {SEED})",
                           "outer_cv": "folds.csv (5 folds)", "scoring": SCORING})
        mlflow.log_text(json.dumps(grid, indent=2, default=str), "search_space.json")

        for k in sorted(np.unique(folds)):
            tr, te = folds != k, folds == k
            search = make_search(est, grid)
            t0 = time.perf_counter()
            search.fit(X[tr], y[tr])
            fit_s = time.perf_counter() - t0
            t0 = time.perf_counter()
            pred = search.predict(X[te])
            pred_ms = (time.perf_counter() - t0) * 1000
            oof[te] = pred

            m = fold_metrics(y[te], pred)
            best = search.best_params_ if grid else {}
            with mlflow.start_run(run_name=f"{name}_fold{k}", nested=True):
                mlflow.log_params({"fold": int(k), **{f"best_{a}": v for a, v in best.items()}})
                mlflow.log_metrics({**m, "search_fit_seconds": fit_s, "predict_ms": pred_ms})
            rows.append({"model": name, "fold": int(k), **m, "fit_seconds": fit_s,
                         "predict_ms": pred_ms, "best_params": json.dumps(best, default=str)})
            print(f"  {name} fold {k}: macro-F1 {m['macro_f1']:.3f} ({fit_s:.1f}s)")

        res = pd.DataFrame(rows)
        metric_cols = [c for c in res.columns if c not in ("model", "fold", "best_params")]
        summary = {"model": name}
        for c in metric_cols:
            summary[f"{c}_mean"] = res[c].mean()
        summary["macro_f1_std"] = res["macro_f1"].std()
        mlflow.log_metrics({k: v for k, v in summary.items() if k != "model"})

        fig, ax = plt.subplots(figsize=(5, 4))
        ConfusionMatrixDisplay.from_predictions(y, oof, labels=CLASSES, ax=ax, colorbar=False)
        ax.set_title(f"{name} (out-of-fold, 172 actors)")
        plt.xticks(rotation=20)
        fig.tight_layout()
        cm_path = RESULTS / f"confusion_{name}.png"
        fig.savefig(cm_path, dpi=150)
        plt.close(fig)
        mlflow.log_artifact(str(cm_path))
    return res, summary, oof


def main():
    for p in (MODEL_TABLE, FOLDS):
        if not p.exists():
            fail(f"{p} not found. Run prepare_dataset.py and split_data.py first.")
    RESULTS.mkdir(exist_ok=True)

    df = pd.read_csv(MODEL_TABLE)
    folds_df = pd.read_csv(FOLDS)[["group_id", "fold"]]
    df = df.merge(folds_df, on="group_id", how="left", validate="one_to_one")
    if df["fold"].isna().any():
        fail("some actors in model_table.csv have no fold in folds.csv")
    tech = [c for c in df.columns if c.startswith(TECH_PREFIX)]
    X = df[tech].to_numpy()
    y = df["target_category"].to_numpy()
    folds = df["fold"].astype(int).to_numpy()
    print(f"Data: {X.shape[0]} actors, {X.shape[1]} techniques, {len(np.unique(folds))} outer folds.")

    mlflow.set_tracking_uri(TRACKING_URI)
    mlflow.set_experiment(EXPERIMENT)

    all_folds, summaries = [], []
    oof_df = df[["group_id", "attack_id", "group_name", "fold", "target_category"]].copy()
    oof_df["n_techniques"] = X.sum(axis=1)
    specs = model_specs()
    for name, (est, grid) in specs.items():
        print(f"\n== {name} ==")
        t0 = time.perf_counter()
        res, summary, oof = evaluate(name, est, grid, X, y, folds)
        summary["total_seconds"] = time.perf_counter() - t0
        all_folds.append(res)
        summaries.append(summary)
        oof_df[f"pred_{name}"] = oof

    summary_df = pd.DataFrame(summaries).sort_values("macro_f1_mean", ascending=False)
    summary_df.to_csv(RESULTS / "summary.csv", index=False)
    pd.concat(all_folds).to_csv(RESULTS / "fold_results.csv", index=False)
    oof_df.to_csv(RESULTS / "oof_predictions.csv", index=False)

    # Final model: one-standard-error rule. Among non-baseline models whose mean
    # macro-F1 is within one std of the best, pick the most interpretable.
    INTERPRETABILITY = ["logistic_regression", "bernoulli_nb", "random_forest"]
    cands = summary_df[~summary_df["model"].isin(BASELINES)]
    top = cands.iloc[0]
    within = cands[cands["macro_f1_mean"] >= top["macro_f1_mean"] - top["macro_f1_std"]]
    best_name = next(m for m in INTERPRETABILITY if m in set(within["model"]))
    print(f"\nWithin one std of best ({top['model']}): {sorted(within['model'])}; selected {best_name}")

    est, grid = specs[best_name]
    with mlflow.start_run(run_name=f"final_{best_name}"):
        mlflow.set_tags(compute_tags())
        search = make_search(est, grid)
        t0 = time.perf_counter()
        search.fit(X, y)
        mlflow.log_params({"model": best_name, "selection_rule": "one-std-error, most interpretable", **search.best_params_})
        mlflow.log_metrics({"refit_seconds": time.perf_counter() - t0,
                            "inner_cv_macro_f1": search.best_score_})
        joblib.dump(search.best_estimator_, RESULTS / "final_model.joblib")
        mlflow.log_artifact(str(RESULTS / "final_model.joblib"))

    cols = ["model", "macro_f1_mean", "macro_f1_std", "accuracy_mean",
            "balanced_accuracy_mean", "fit_seconds_mean", "total_seconds"]
    print("\n=== Summary (outer 5-fold CV, sorted by macro-F1) ===")
    print(summary_df[cols].round(3).to_string(index=False))
    print(f"\nFinal model: {best_name}, best params on all data: {search.best_params_}")
    print(f"Results saved to {RESULTS}/. MLflow UI: mlflow ui --backend-store-uri {TRACKING_URI}")


if __name__ == "__main__":
    main()

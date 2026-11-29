"""Error analysis for the selected Tier 1 model (logistic regression).

Reads:  results/oof_predictions.csv, results/final_model.joblib,
        data/processed/actor_categories.csv, data/processed/techniques.csv,
        data/features/model_table.csv (column order only)
Writes: results/misclassified.csv, results/top_coefficients.csv,
        results/error_by_technique_count.png

Uses out-of-fold predictions, so every actor is judged by a model that
never saw it in training.
"""
import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

import model_utils  # noqa: F401  (needed to load the saved pipeline)

MODEL = "logistic_regression"
TOP_K = 5

oof = pd.read_csv("results/oof_predictions.csv")
cats = pd.read_csv("data/processed/actor_categories.csv")[["attack_id", "confidence", "source_note"]]
df = oof.merge(cats, on="attack_id", how="left")
df["pred"] = df[f"pred_{MODEL}"]
df["correct"] = df["pred"] == df["target_category"]
df["relabelled_m3"] = df["source_note"].str.contains("M3 rule", na=False) & \
    ~df["source_note"].str.contains("confirmed", na=False)

print(f"Model: {MODEL}. Out-of-fold accuracy: {df['correct'].mean():.3f} ({(~df['correct']).sum()} errors of {len(df)})")

# 1. Which classes are confused
print("\n=== 1. Confusion (rows = true, columns = predicted) ===")
print(pd.crosstab(df["target_category"], df["pred"]).to_string())

# 2. Errors vs documentation volume
bands = pd.cut(df["n_techniques"], [0, 3, 9, 29, 1000], labels=["1-3", "4-9", "10-29", "30+"])
by_band = df.groupby(bands, observed=True)["correct"].agg(actors="size", accuracy="mean")
print("\n=== 2. Accuracy by number of documented techniques ===")
print(by_band.round(3).to_string())
print("Median techniques: correct", df.loc[df["correct"], "n_techniques"].median(),
      "| wrong", df.loc[~df["correct"], "n_techniques"].median())

fig, ax = plt.subplots(figsize=(6, 4))
by_band["accuracy"].plot(kind="bar", ax=ax)
for i, (n, a) in enumerate(zip(by_band["actors"], by_band["accuracy"])):
    ax.text(i, a, f"n={n}", ha="center", va="bottom")
ax.set_title(f"{MODEL}: out-of-fold accuracy by documented techniques")
ax.set_xlabel("Documented techniques per actor")
ax.set_ylabel("Accuracy")
ax.set_ylim(0, 1)
plt.xticks(rotation=0)
fig.tight_layout()
fig.savefig("results/error_by_technique_count.png", dpi=150)
plt.close(fig)

# 3. Errors vs label quality
print("\n=== 3. Accuracy by label confidence and M3 relabelling ===")
for col in ("confidence", "relabelled_m3"):
    print(df.groupby(col)["correct"].agg(actors="size", accuracy="mean").round(3).to_string(), "\n")

# 4. Techniques driving each class (final model coefficients)
pipe = joblib.load("results/final_model.joblib")
tech_cols = [c for c in pd.read_csv("data/features/model_table.csv", nrows=0).columns
             if c.startswith("attack-pattern--")]
kept = [c for c, keep in zip(tech_cols, pipe.named_steps["minfreq"].support_) if keep]
names = pd.read_csv("data/processed/techniques.csv").set_index("id")["name"]
clf = pipe.named_steps["clf"]
rows = []
for i, cls in enumerate(clf.classes_):
    coefs = pd.Series(clf.coef_[i], index=kept)
    nonzero = int((coefs != 0).sum())
    for tech, w in coefs.sort_values(ascending=False).head(TOP_K).items():
        rows.append({"class": cls, "technique": names.get(tech, tech), "coefficient": round(w, 3)})
    print(f"{cls}: {nonzero} of {len(kept)} techniques have non-zero weight")
top = pd.DataFrame(rows)
print(f"\n=== 4. Top {TOP_K} techniques pushing towards each class ===")
print(top.to_string(index=False))
top.to_csv("results/top_coefficients.csv", index=False)

cols = ["attack_id", "group_name", "target_category", "pred", "n_techniques", "confidence", "relabelled_m3"]
df.loc[~df["correct"], cols].sort_values("n_techniques").to_csv("results/misclassified.csv", index=False)
print("\nSaved results/misclassified.csv, results/top_coefficients.csv, results/error_by_technique_count.png")

# Model Card: Tier 1 Threat Actor Category Classifier

## Model Details
- **Model:** L1-regularised logistic regression (scikit-learn 1.7.2), version 1.0, 29 November 2026.
- **Author:** Kevin Casey-Sawyer (SETU HDipSc, Data Handling and Infrastructure for AI).
- **File:** `results/final_model.joblib` (load with `model_utils.py` available).
- **Selected hyperparameters:** penalty L1, C = 10, `min_count` = 1 (no frequency filtering; L1 performs the feature selection).

## Intended Use
- **Intended users:** SOC and threat-intelligence analysts.
- **Intended use:** decision support. Given the set of ATT&CK techniques linked to an actor, it suggests the most likely category (Nation-State, Cybercriminal, Other/Unknown) as a starting hint for analysis.
- **Out of scope:** automated attribution, and any legal, diplomatic or public attribution decision based on its output alone.

## Architecture
A scikit-learn `Pipeline`: `MinFrequency` technique filter → logistic regression (saga solver, L1 penalty, `class_weight="balanced"`). Random forest and Bernoulli naive Bayes scored within one standard deviation of each other. Under the pre-stated one-standard-error rule, the most interpretable model was selected: logistic regression's per-class coefficients show which techniques push a prediction towards each category. L1 keeps 61–71 of the 498 techniques per class.

## Training Data
- **Source:** MITRE ATT&CK Enterprise STIX v19.2 (SHA-256 pinned).
- **Size:** 172 active actors × 498 binary technique features (1 = MITRE links the actor to the technique).
- **Classes:** Nation-State 85, Other/Unknown 44 (incl. 2 merged Hacktivist), Cybercriminal 43.
- **Labels:** derived from each group's MITRE description under one written rule (Nation-State = stated/suspected state link or espionage/sabotage against government, diplomatic, defence or critical-infrastructure targets; Cybercriminal = stated financial motive; otherwise Other/Unknown). Drafted with an AI assistant; 30 flagged labels reviewed against the MITRE text (12 changed).

## Evaluation Methodology
Nested cross-validation. The outer loop uses 5 saved stratified folds (`folds.csv`, `random_state=42`); test actors are used only for scoring. The inner loop is a 3-fold stratified grid search on the training folds (40 configurations for this model), scored on macro-F1. Compared against a majority-class baseline and a technique-count-only baseline.

## Performance
| Model | Macro-F1 (mean ± std) | Accuracy |
|---|---|---|
| **Logistic regression (selected)** | **0.528 ± 0.062** | **0.553** |
| Random forest | 0.543 ± 0.070 | 0.588 |
| Bernoulli naive Bayes | 0.524 ± 0.075 | 0.559 |
| Technique-count baseline | 0.394 ± 0.072 | 0.449 |
| Majority-class baseline | 0.221 ± 0.002 | 0.494 |

Per-class recall (out-of-fold): Nation-State 0.58, Cybercriminal 0.40, Other/Unknown 0.66. Accuracy is 0.74 for actors with 30+ documented techniques, but 0.42–0.46 for those with 4–29.

## Limitations
- **Sink class:** Other/Unknown is over-predicted (73 predictions for 44 true members).
- **Documentation volume:** performance depends on how much has been published about an actor, not only on its behaviour.
- **Label–feature overlap:** techniques such as Financial Theft and Data Encrypted for Impact nearly restate the Cybercriminal label definition.
- **Motive vs behaviour:** well-documented errors sit on the motive/sponsor boundary (e.g. Wizard Spider, Contagious Interview, RedCurl). Techniques describe *how* an actor operates, not *who* sponsors it or *why*.
- **Single source:** features and labels both come from MITRE; labels are not independently verified.

## Ethical Considerations & Appropriate Use
A wrong attribution, especially to a state, could inform diplomatic, legal or defensive decisions. Outputs are hints, not findings, and must be confirmed by an analyst with independent evidence. MITRE's attributions draw mainly on US government and Western vendor reporting, so "Nation-State" reflects those sources' judgements. The model contains no data about victims or private individuals.

## How to Use
```python
import joblib, pandas as pd, model_utils
model = joblib.load("results/final_model.joblib")
X = pd.read_csv("data/features/model_table.csv").filter(like="attack-pattern--")
print(model.predict(X.head()))
```
Input must have the same 498 technique columns, in the same order as `model_table.csv`.

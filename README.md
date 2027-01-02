# Threat Actor Attack Prediction System

## 1. Project Overview

This project builds a machine learning system to predict the **Threat Actor Category** (Nation-State, Cybercriminal or Other/Unknown) from observed attack techniques. A secondary task ranks the **specific actors** whose documented techniques are most similar.

- **Data Source:** MITRE ATT&CK STIX Data (Enterprise Domain).
- **Limitations:** This initial iteration uses a single-source dataset (MITRE ATT&CK). It does **not** incorporate temporal data (time of day/year), specific victim company names, or data exfiltration details. Future iterations will expand to a multi-source design to address these variables.

## Roadmap: Improving Accuracy
The served model is correct about 60% of the time in cross-validation. I intend to improve this mainly by adding more data. The aim for the next version is at least 80%, which is a target, not a prediction: techniques show *how* an actor operates, while the labels describe *who* and *why*.

### Add tools and malware as features
ATT&CK already links groups and campaigns to software (`malware` and `tool` objects, via `uses` relationships).
- Add one yes/no column per tool or malware family, beside the technique columns.
- Apply the minimum-frequency filter inside each training fold, as most software is rare.
- Compare techniques only, software only, and both, on the same test data.
- Watch for shortcuts: software unique to one actor identifies the actor, not the category.

### Add more labelled examples
An initial goal is 500 or more examples (a planning figure, not a proven threshold).

| Source | What it could add | Limit |
|---|---|---|
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Attributed activity with ATT&CK technique mappings | Needs extraction and de-duplication |
| [CTI-HAL](https://arxiv.org/abs/2504.05866) | 81 reports hand-mapped to techniques | Actor and category still need checking |
| [STIX 2.1 report dataset](https://arxiv.org/abs/2607.23312) | 150 reports with ATT&CK mappings | Check availability, licence and overlap |
| ATT&CK campaigns (new releases) | More incident-level examples | Grows slowly |

### Check and enrich labels
[MISP threat-actor galaxy](https://github.com/MISP/misp-galaxy), [ETDA Threat Group Cards](https://apt.etda.or.th/) and [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/actors) can help check labels, match aliases and add context. They are mainly actor directories, so they do not by themselves add technique-labelled examples. They also draw on each other and on ATT&CK, so agreement is not independent proof.

### Rules for adding data
- Check each source's licence or terms first and list it in `LICENSE`.
- Remove duplicate reports and merge actor aliases.
- Keep all examples from one actor or campaign in the same fold.
- Keep a final hold-out set that is used once.

## Quick Start (Windows PowerShell)

Copy each command one line at a time. After each step, check you see the "✅ You should see" line before moving on.

### Before you start (one-time)
You need three things installed:
- **Python 3.10** – check with `python --version`
- **Git** – check with `git --version`
- **Git LFS** – check with `git lfs version` (if missing, install from https://git-lfs.com)
- **Docker Desktop** – only needed for Step 6

### Step 1 – Get the project
```
git lfs install; git clone https://github.com/Kevlar501/Threat-Actor-Prediction-Infrastructure.git; cd Threat-Actor-Prediction-Infrastructure
```
✅ You should see the files download, then your prompt ends in `Threat-Actor-Prediction-Infrastructure>`.

### Step 2 – Set up Python (creates a private environment for this project)
**Requires Python 3.10** (developed on 3.10.6). The pinned libraries will not all install on 3.9.

Check your version with `python --version`. If it shows 3.10, run:

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
```

If it shows another version, install [Python 3.10](https://www.python.org/downloads/release/python-31011/) and run this instead (it uses the default per-user install path):

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe" -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
```
✅ Your prompt now starts with `(.venv)` and the install finishes without red errors.

> Every time you open a new terminal, re-run only `.\.venv\Scripts\Activate.ps1` (you don't need to reinstall).

### Step 3 – Run the pipeline (in this order)
| # | Command | What it does | ✅ Last line you should see |
|---|---|---|---|
| 1 | `python fetch_mitre.py` | Downloads MITRE ATT&CK v19.2 and checks it isn't corrupted | `Data acquisition complete and verified.` |
| 2 | `python transform_data.py` | Turns the raw file into tables and the feature table | `Check: 131 rows labelled ...` |
| 3 | `python prepare_dataset.py` | Validates and cleans the data for modelling | Class counts: Nation-State 85, Other/Unknown 44, Cybercriminal 43 |
| 4 | `python split_data.py` | Splits actors into 5 test folds with no overlap | Fold table with 17 Nation-State per fold |
| 5 | `python eda.py` | Prints statistics and saves charts to `figures/` | `Figures saved to figures/` |
| 6 | `python train.py` | Trains and compares 5 models with nested cross-validation; logs to MLflow (~1–2 min) | `Final model: logistic_regression, ...` |
| 7 | `python error_analysis.py` | Analyses the selected model's mistakes; saves results to `results/` | `Saved results/misclassified.csv, ...` |

**To view the experiments:** run `mlflow ui --backend-store-uri sqlite:///mlflow.db`, then open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop it.

If any script prints `ERROR:`, it has stopped on purpose. Read the message, fix that, and re-run the same step.

### Step 4 – Retrain with extended data
Adds 20 labelled ATT&CK campaigns (`data/extended/campaign_labels.csv`) to the training folds, compares old and new models on the same test folds, and registers both in the MLflow Model Registry.
```powershell
python retrain.py
```
✅ You should see a `v1 vs v2` table and `v2 PROMOTED`.

The new version is promoted only if its mean macro-F1 is at least equal to the old one's. Retraining is started manually.

### Step 5 – Run the secondary task (actor matching)
```powershell
python profile_match.py
```
✅ You should see a results table for `3_techniques`, `5_techniques`, `10_techniques` and `campaigns`.

### Step 6 – Run the inference service
Needs Docker Desktop, open with its engine running.
```powershell
docker compose up -d --build --wait
```
Send a prediction:
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/predict -ContentType 'application/json' -Body '{"techniques":["T1566.001","T1059.001","T1486"]}' | ConvertTo-Json
```
✅ You should see a category, three probabilities and the model version.

Other addresses: `/health`, `/model-info` and `/docs` (interactive API page).

**Load test with 1 and 3 copies** (results are added to `results/load_test.csv`):
```powershell
python serve/load_test.py 1-replica
docker compose up -d --scale api=3 --wait
python serve/load_test.py 3-replicas
```

**Roll back or promote a model** (run Step 4 first, so the registry exists):
```powershell
python retrain.py --rollback
python retrain.py --promote 2
```
After either one, restart the service so it loads the change:
```powershell
docker compose restart api
```
`--rollback` returns to the first model of the latest training run. Each run of `retrain.py` adds two new version numbers, so use the number it prints when promoting.

**Stop the service:** `docker compose down`

### Using it on an incident
1. Identify the behaviours seen and look up their technique IDs at [attack.mitre.org](https://attack.mitre.org/techniques/enterprise/).
2. Start the service (Step 6) and wait until it is running.
3. Send the IDs to the model, using either option below.

**Option A: in your browser**
1. Open http://127.0.0.1:8080/docs
2. Click **POST /predict**, then **Try it out**.
3. Replace the example in the request box with your IDs, in this format:

```json
{"techniques": ["T1566.001", "T1059.001", "T1486"]}
```

4. Click **Execute** and read the result under **Response body**.

**Option B: in PowerShell** (change the IDs to yours)

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/predict -ContentType 'application/json' -Body '{"techniques":["T1566.001","T1059.001","T1486"]}' | ConvertTo-Json
```

**Reading the result:** `prediction` is the most likely category, `probabilities` shows the score for all three, and `unknown` lists any IDs the model did not recognise. The example above returned Cybercriminal at 52%, so treat it as a starting hint and confirm with other evidence.

The service does not read free-text descriptions or name a specific actor.

### If something goes wrong
| Problem | Fix |
|---|---|
| `running scripts is disabled on this system` when activating | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again |
| `python` not found, or the wrong version | Install Python 3.10 and tick "Add Python to PATH" |
| CSV files contain text like `version https://git-lfs...` | Git LFS wasn't set up before cloning. Run `git lfs install; git lfs pull` |
| `No module named pandas` (or similar) | You forgot to activate. Run `.\.venv\Scripts\Activate.ps1` |

### Saving your changes to GitHub (optional helper)
`git-auto.ps1` stages, commits and pushes everything in one go.

- With a message: `.\git-auto.ps1 "Describe what you changed"`
- Without one, it asks you for a message: `.\git-auto.ps1`

It shows the files it's about to commit before asking for the message. **Check that list.** The script stages *every* changed file that isn't excluded by `.gitignore`, so a stray file would get committed too. If nothing has changed, it says so and stops. If the push fails, your commit is still saved locally.

> If you get `running scripts is disabled`, use the same fix as above: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

## System Architecture

![System architecture](figures/architecture.png)

## 2. Data Storage & Management

### Directory Structure

```text
Threat-Actor-Prediction-Infrastructure/
├── README.md
├── LICENSE
├── .gitignore                       # Excludes .venv/ and the raw STIX file
├── .gitattributes                   # Tracks data CSVs with Git LFS
├── mlflow.db                        # Local MLflow tracking store (git-ignored, created by train.py)
├── git-auto.ps1                     # Helper: stage, commit and push all changes in one command
├── requirements.txt                 # Pinned dependencies
├── fetch_mitre.py                   # 1. Download + SHA-256 verify raw data
├── transform_data.py                # 2. Build processed CSVs + feature table; label checks
├── prepare_dataset.py               # 3. Validate, clean (active only, drop empty, merge Hacktivist)
├── split_data.py                    # 4. Stratified 5-fold CV assignment + leakage checks
├── eda.py                           # 5. Statistics and figures
├── train.py                         # 6. Nested CV training of 5 models, MLflow tracking
├── model_utils.py                   # Custom pipeline parts (feature filter) used by train.py
├── error_analysis.py                # 7. Error analysis of the selected model
├── retrain.py                       # Retrain with campaigns; register, promote, roll back
├── profile_match.py                 # Secondary task: actor matching by similarity
├── Dockerfile                       # Image for the inference API
├── docker-compose.yml               # API copies behind an Nginx proxy
├── .dockerignore                    # Limits what goes into the image
├── serve/                           # Inference service
│   ├── app.py                       # FastAPI application
│   ├── requirements.txt             # Versions used in the container
│   ├── nginx.conf                   # Load balancing
│   ├── build_technique_map.py       # Creates technique_map.json
│   ├── technique_map.json           # ATT&CK ID to STIX ID
│   └── load_test.py                 # Load test
├── MODEL_CARD.md                    # Documentation of the selected model
├── ARCHITECTURE_EXPLANATION.md      # Plain-language walkthrough of the pipeline
├── results/                         # Model outputs (committed)
│   ├── summary.csv                  # Mean/std metrics per model
│   ├── fold_results.csv             # Per-fold metrics and best hyperparameters
│   ├── oof_predictions.csv          # Out-of-fold prediction for every actor
│   ├── misclassified.csv            # Actors the selected model got wrong
│   ├── top_coefficients.csv         # Techniques driving each class
│   ├── final_model.joblib           # Selected model, refitted on all 172 actors
│   ├── champion/                    # Model and metadata served by the API
│   ├── retrain_*.csv                # Old vs new model comparison
│   ├── tier2_*.csv                  # Actor-matching results
│   ├── load_test.csv                # Load test measurements
│   ├── screenshots/                 # Deployment and testing evidence
│   └── *.png                        # Confusion matrices, error-by-technique-count figure
├── apply_label_rule.py              # One-off: applied the written labelling rule to flagged labels
├── figures/                         # EDA charts (01–05) and architecture.png
└── data/
    ├── extended/
    │   └── campaign_labels.csv          # 20 campaign labels with reasons (retraining)
    ├── raw/
    │   ├── enterprise-attack-19.2.json  # Pinned v19.2, downloaded by fetch_mitre.py, excluded from Git
    │   └── MANIFEST.md                  # Version, SHA-256 checksum, download date
    ├── processed/                       # (Git LFS)
    │   ├── actors.csv                   # Actor metadata incl. revoked/deprecated flags
    │   ├── techniques.csv               # Technique metadata
    │   ├── relationships.csv            # Actor-technique links
    │   └── actor_categories.csv         # Tier 1 labels (curated, not generated), with source notes
    └── features/                        # (Git LFS)
        ├── features.csv                 # Full feature table: 191 actors x 498 techniques
        ├── model_table.csv              # Modelling table: 172 actors, 3 classes
        └── folds.csv                    # CV fold assignment for each actor
```

### Storage Justification
The processed dataset is small (<1MB), making CSVs the most appropriate format for inspectability and zero-setup overhead. A relational database was considered but deemed unnecessary for this data scale.

## 3. Data Transformation & Features

### Feature Table (`data/features/features.csv`: 191 rows, 502 columns)

| Column(s) | Count | Datatype | Role | Description | How it is obtained |
|---|---|---|---|---|---|
| `group_id` | 1 | string | Identifier | STIX ID of the MITRE intrusion set (threat actor), e.g. `intrusion-set--<uuid>`. One row per actor. | Taken from the STIX bundle. Matches `source_id` in `relationships.csv`. |
| `group_name` | 1 | string | Metadata | Actor name as published by MITRE (e.g. APT38). | Taken from the STIX bundle. Not a model input. |
| `group_type` | 1 | string | Metadata | STIX object type. Always `intrusion-set`, so it carries no information. | Taken from the STIX bundle. Not a model input. |
| `attack-pattern--<uuid>` | 498 | integer (0/1) | Feature | 1 if MITRE records the actor as using this technique, otherwise 0. | Built from actor-to-technique relationships in `relationships.csv`. |
| `target_category` | 1 | string (categorical) | Target (Tier 1) | Coarse actor category: Nation-State, Cybercriminal, Hacktivist or Other/Unknown. | Looked up from `actor_categories.csv`. **176 active actors labelled: Nation-State 86, Cybercriminal 43, Other/Unknown 45, Hacktivist 2. The 15 revoked or deprecated groups have no label, default to Other/Unknown, and are removed by `prepare_dataset.py`.** |

### Modelling Table (`data/features/model_table.csv`: 172 rows)
Produced by `prepare_dataset.py` from `features.csv`: active actors only, the 4 actors with no documented techniques removed, Hacktivist merged into Other/Unknown. Same 498 technique columns, plus `attack_id` (e.g. G0007); `group_type` dropped. Classes: Nation-State 85, Other/Unknown 44, Cybercriminal 43.

### Feature Engineering

- **Technique Flags:** Binary columns for each MITRE technique, named by its STIX ID (e.g., `attack-pattern--72b74d71-8169-42aa-92e0-e7b04b9f5a08`), indicating presence in an actor's behavioral profile.
- **Labeling:**
  - **Tier 1 (Coarse):** Single-label classification, trained as 3 classes (Nation-State, Cybercriminal, Other/Unknown).
  - **Tier 2 (Fine):** Specific-actor matching by similarity search, not a trained classifier, because each actor has only one row.

### Secondary Task: Actor Matching (`profile_match.py`)

Actors are ranked by cosine, Jaccard or IDF-weighted cosine similarity between technique sets. Cosine results:

| Test | Correct first | In top 5 |
|---|---|---|
| 3 known techniques | 46% | 83% |
| 5 known techniques | 72% | 96% |
| 10 known techniques | 96% | 100% |
| 22 real campaigns | 9% | 18% |

The first three tests use techniques already in the actor's profile (123 actors with 10 or more), so they measure how distinctive profiles are. The campaign test is the realistic one: listing the most documented actors scores 23% in the top 5, so this method **does not reliably attribute real campaigns**.

## 4. Data Labeling & Curation

### Coarse Categories (Tier 1)

Threat actors are classified into four coarse categories:

1. **Nation-State**: State-sponsored actors engaged in cyber-espionage or sabotage.
2. **Cybercriminal**: Actors primarily motivated by financial gain.
3. **Hacktivist**: Actors motivated by political or social ideology.
4. **Other/Unknown**: Actors with unclear, mixed, or unclassified motivations.

- Hacktivist has only 2 actors, too few for 5-fold stratified cross-validation, so `prepare_dataset.py` merges it into Other/Unknown before modelling.

**Labeling Strategy & Source Independence:**

MITRE ATT&CK has no structured motivation field, so Tier 1 labels were derived from each group's MITRE `description` text using one written rule:

- **Nation-State:** the text states or suspects a link to a government or state sponsor, **or** describes espionage/sabotage against government, diplomatic, defence or critical-infrastructure targets.
- **Cybercriminal:** a financial motive is stated (theft, ransomware, extortion, BEC) and there is no state link.
- **Other/Unknown:** everything else (origin only, unclear motive, ideological, corporate espionage).

A first draft of the labels was produced with an AI assistant (Claude) from the MITRE text. The 30 labels flagged for review were checked against the MITRE descriptions and resolved by applying the rule (`apply_label_rule.py`): 12 changed category and 18 were confirmed. Because labels and features both come from MITRE, the labels are not independent of the features (see Limitations).

### Handling Missing Data

To maintain dataset integrity without introducing bias through imputation:

- **No missing values:** the technique columns are complete. A 0 means "not documented by MITRE", not "never used".
- **Empty profiles:** the 4 actors with no documented techniques are removed by `prepare_dataset.py`, because they give the model nothing to learn from.

## 5. Data Splitting & Leakage Prevention

### Splitting Strategy
- **Method:** `StratifiedKFold` (5 folds, `shuffle=True`, `random_state=42`), stratified by `target_category`, in `split_data.py`. Fold assignments are saved to `data/features/folds.csv` so every model is evaluated on identical folds.
- **Leakage check:** the script stops with an error if any actor appears in both train and test, or if a class varies by more than 1 actor across folds.
- **Why not `StratifiedGroupKFold`:** with one row per actor, each actor is already its own group. `StratifiedGroupKFold`'s greedy algorithm produced uneven folds here (Nation-State 13–23 per fold), so exact stratification is used.

### Preprocessing Pipeline
- Features are binary (0/1), so no scaling or encoding is needed.
- **Critical Rule:** any feature selection (e.g. a minimum-frequency filter) is fitted inside each training fold within a scikit-learn `Pipeline`, never on the full dataset.
- The frequency filter is `MinFrequency` in `model_utils.py`; its `min_count` is tuned as a hyperparameter. The v1 model's L1 penalty also does feature selection (61–71 of 498 techniques kept per class). The served v2 model uses L2 and keeps all 385 that pass the frequency filter.

## 6. Modelling & Experiments

- **Task:** Tier 1, 3 classes, 172 actors. The secondary task is described in Section 3.
- **Evaluation:** nested cross-validation. Outer loop = the 5 saved folds in `folds.csv`; test actors are only used for scoring. Inner loop = `GridSearchCV` with 3-fold stratified CV on the training folds, scoring macro-F1.

| Model | Hyperparameters searched | Configs |
|---|---|---|
| Majority-class baseline | – | 1 |
| Technique-count baseline (LR on count only) | C: 0.01–100 | 5 |
| Logistic regression (balanced, saga) | C: 0.01–100; penalty L1/L2; min_count 1/2/3/5 | 40 |
| Random forest (balanced) | trees 100/300; max_depth None/10/20; min_samples_leaf 1/3; max_features sqrt/log2; min_count 1/2/5 | 72 |
| Bernoulli naive Bayes | alpha 0.01–1.0; min_count 1/2/3/5 | 16 |

- **Results (macro-F1, mean ± std over 5 outer folds):** RF 0.543 ± 0.070, LR 0.528 ± 0.062, NB 0.524 ± 0.075, count baseline 0.394 ± 0.072, majority 0.221 ± 0.002.
- **Selection rule (one-standard-error):** among models within one std of the best, choose the most interpretable. RF, LR and NB were all within one std, so **logistic regression** (L1, C=10) was selected for its per-class coefficients. See `MODEL_CARD.md`. This rule was adopted after the first run showed a tie, not fixed in advance.
- **Compute:** CPU only (16 threads, `n_jobs=-1`). The full nested search takes about 70 seconds; NB fits in 0.1s vs 5–6s for RF/LR. A GPU would add cost with no benefit for models of this size.
- **Tracking:** every model and fold is logged in MLflow (`mlflow.db`); summaries are exported to `results/`.

## 7. Retraining & Inference Service

### Extended data
ATT&CK v19.2 has 31 campaigns not attributed to any actor. 11 were excluded because they were linked to known actors or shared by several, and 20 were labelled with the rule in Section 4 (drafted with Claude, then reviewed). The most similar campaign–actor pair had a Jaccard similarity of 0.48.

### Results
Same 5 test folds; campaigns are only ever used for training.

| Metric (mean over 5 folds) | v1: 172 actors | v2: + 20 campaigns |
|---|---|---|
| Macro-F1 | 0.528 ± 0.062 | 0.589 ± 0.077 |
| Accuracy | 0.553 | 0.605 |
| Recall: Nation-State | 0.576 | 0.612 |
| Recall: Cybercriminal | 0.397 | 0.489 |
| Recall: Other/Unknown | 0.658 | 0.708 |

v2 appears better (3 folds up, 1 unchanged, 1 slightly down), but the gain is smaller than the fold-to-fold spread, so it is not conclusive.

### Versioning and deployment
Both versions are registered in the MLflow Model Registry. The `champion` alias marks the live one, which is exported to `results/champion/` and loaded by the API at startup.

### Scaling
FastAPI runs in Docker behind Nginx. Each API copy is limited to 0.5 CPU and 512 MB. Averages of two runs:

| Concurrent requests | Requests/s (1 → 3 copies) | Median ms | 95th percentile ms |
|---|---|---|---|
| 1 | 295 → 377 | 2.3 → 2.5 | 3.0 → 3.2 |
| 10 | 355 → 849 | 13 → 7 | 69 → 42 |
| 50 | 346 → 783 | 120 → 45 | 216 → 187 |

No requests failed. Each copy reached its CPU limit, using about 90 MB of memory.

### Limitations
- Restarting all copies to change model causes a brief outage.
- Load tests ran on one PC, with the load generator on the same machine.
- No authentication or rate limiting; the service only listens on `127.0.0.1`.
- `mlflow.db` is not committed, so run `retrain.py` to recreate the registry.

## 8. Reproducibility

### Data, Dependencies and Labeling

- **Pinned Version:** MITRE ATT&CK STIX v19.2 (Enterprise), released August 5, 2026.
- **Checksums:** All raw files verified via SHA-256 in `data/raw/MANIFEST.md`. For the enterprise domain: `sha256:dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4`.
- **Dependencies:** Exact versions pinned in `requirements.txt` (e.g., `scikit-learn==1.7.2`). Developed on Python 3.10.6.
- **Seeds:** `random_state=42` applied to all splits and model initializations.
- **Labeling Source:** MITRE group description text only, under the written rule in Section 4. Each actor's label, attribution status, confidence and evidence are recorded row-by-row in `data/processed/actor_categories.csv` (`source_note` column).
- **Experiment tracking:** MLflow 3.18.0 (pinned). Re-running `train.py` reproduced identical metrics (fixed seeds, saved folds).
- **Run time:** about 70 seconds for the full nested search on a 16-thread CPU.

### Reproducing the environment and data

- See **Quick Start** above.


## 9. Limitations & Future Iterations

### Known Limitations

- **Single-Source Dependency:** The current model relies exclusively on MITRE ATT&CK data for technique features. It cannot account for temporal patterns (e.g., time of day or seasonality), specific victim organizations, or the nature of compromised data. Later iterations will expand to a multi-source design incorporating incident and victim-context data to address these variables.

- **Label Circularity Risk:** Labels and features both come from MITRE, so the model may partly learn MITRE's descriptive patterns rather than independent ground truth. The EDA shows a related effect: Other/Unknown actors are far less documented (median 9 techniques vs 29 for Nation-State), partly because thinly described actors fall into Other/Unknown under the labelling rule. A technique-count baseline measures how much of the model's performance comes from this. Planned mitigation: cross-check labels against an independent open source (the MISP threat-actor galaxy).

- **Source Attribution Bias:** MITRE's group descriptions cite mainly US government advisories and Western commercial vendors, which have political and commercial incentives to frame adversaries as state-linked. "Stated" therefore means "stated by these sources", not independently confirmed.

- **Exposure Bias in Actor Coverage:** An actor's number of documented technique relationships correlates with media and vendor attention rather than operational capability. Well-reported groups are over-represented in training data; newer, less-publicized, or less-successful actors may be under-represented or excluded entirely (actors with no documented techniques are dropped). Model accuracy reflects this (v1): 0.74 for actors with 30+ documented techniques vs 0.42–0.46 for those with 4–29.

- **Class Imbalance in Coarse Categories:** Nation-State makes up 49% of the modelling table (85 of 172). Hacktivist (2 actors) was consolidated into Other/Unknown because it was too small for 5-fold stratification. Macro-F1 and per-class precision/recall are used instead of accuracy, with a majority-class baseline (49.4% accuracy) as the minimum to beat.

- **Label–Feature Overlap:** some top Cybercriminal techniques (Financial Theft, Data Encrypted for Impact) nearly restate the labelling rule, so part of the model's skill reflects the label definition rather than independent behaviour.

- **Other/Unknown as a Sink Class:** v1 predicts it 73 times for 44 true members (28 Nation-State and 16 Cybercriminal actors leak into it), because "unknown" is a catch-all, not a coherent behaviour.

- **Motive vs Behaviour:** well-documented errors sit on the motive/sponsor boundary (e.g. Wizard Spider predicted Nation-State, Contagious Interview predicted Cybercriminal, RedCurl predicted Nation-State). Labels encode *who and why*; techniques encode *how*.

- **Scalability:** The current CSV-based infrastructure is appropriate for this dataset size but will require a relational database and a name-resolution layer as additional sources are integrated.

### Future Iterations
- Cross-check labels against an independent open source (MISP threat-actor galaxy).
- Linux/macOS Quick Start.
- Improve actor matching with campaign, malware and tool data, and allow a "no confident match" answer.
- Ablation without definitional techniques; an abstain option for low-confidence predictions.
- Context features (malware/software used, target sectors) to separate actors with similar tradecraft.
- Increase accuracy mainly through more data (see **Roadmap: Improving Accuracy**).
- Add tool and malware features, and compare them with techniques alone.
- Try gradient boosting once the data has improved.
- Allow the model to abstain, and report both accuracy and how often it answers.
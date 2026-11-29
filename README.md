# Threat Actor Attack Prediction System

## 1. Project Overview

This project builds a machine learning system to predict the **Threat Actor Category** (e.g., Nation-State, Cybercriminal) and, where data permits, the **Specific Actor** responsible for a cyber event, based on observed attack techniques.

- **Data Source:** MITRE ATT&CK STIX Data (Enterprise Domain).
- **Limitations:** This initial iteration uses a single-source dataset (MITRE ATT&CK). It does **not** incorporate temporal data (time of day/year), specific victim company names, or data exfiltration details. Future iterations will expand to a multi-source design to address these variables.

## Quick Start (Windows PowerShell)

Copy each command one line at a time. After each step, check you see the "✅ You should see" line before moving on.

### Before you start (one-time)
You need three things installed:
- **Python 3.10** – check with `python --version`
- **Git** – check with `git --version`
- **Git LFS** – check with `git lfs version` (if missing, install from https://git-lfs.com)

### Step 1 – Get the project
```
git lfs install; git clone https://github.com/Kevlar501/Threat-Actor-Prediction-Infrastructure.git; cd Threat-Actor-Prediction-Infrastructure
```
✅ You should see the files download, then your prompt ends in `Threat-Actor-Prediction-Infrastructure>`.

### Step 2 – Set up Python (creates a private environment for this project)
```
python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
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

If any script prints `ERROR:`, it has stopped on purpose. Read the message, fix that, and re-run the same step.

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

## 2. Data Storage & Management

### Directory Structure

```text
Threat-Actor-Prediction-Infrastructure/
├── README.md
├── LICENSE
├── .gitignore                       # Excludes .venv/ and the raw STIX file
├── .gitattributes                   # Tracks data CSVs with Git LFS
├── git-auto.ps1                     # Helper: stage, commit and push all changes in one command
├── requirements.txt                 # Pinned dependencies
├── fetch_mitre.py                   # 1. Download + SHA-256 verify raw data
├── transform_data.py                # 2. Build processed CSVs + feature table; label checks
├── prepare_dataset.py               # 3. Validate, clean (active only, drop empty, merge Hacktivist)
├── split_data.py                    # 4. Stratified 5-fold CV assignment + leakage checks
├── eda.py                           # 5. Statistics and figures
├── apply_label_rule.py              # One-off: applied the written labelling rule to flagged labels
├── figures/                         # EDA charts (01–05) produced by eda.py
└── data/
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
| `target_category` | 1 | string (categorical) | Target (Tier 1) | Coarse actor category: Nation-State, Cybercriminal, Hacktivist or Other/Unknown. | Looked up from `actor_categories.csv`. **Labels come from the first-pass actor_categories.csv and are still being refined: Nation-State 88, Cybercriminal 43, Hacktivist 2, Other/Unknown 58 (43 labeled Other/Unknown, plus 15 revoked or deprecated groups with no label that default to Other/Unknown).** |

### Feature Engineering

- **Technique Flags:** Binary columns for each MITRE technique, named by its STIX ID (e.g., `attack-pattern--72b74d71-8169-42aa-92e0-e7b04b9f5a08`), indicating presence in an actor's behavioral profile.
- **Labeling:**
  - **Tier 1 (Coarse):** Single-label classification (Nation-State, Cybercriminal, Hacktivist, Other).
  - **Tier 2 (Fine):** Multi-class classification of specific actor names.

### Exposure Filtering

- **Inclusion Threshold:** Actors with fewer than **4** documented technique relationships are excluded from Tier 2 training to prevent noise.
- **Tier 2 Confidence Tiers:**
  - **High-Confidence:** Actors with **≥10** techniques → Single-name prediction.
  - **Low-Confidence:** Actors with **4–9** techniques → Ranked candidate list (no single-name prediction).

## 4. Data Labeling & Curation

### Coarse Categories (Tier 1)

Threat actors are classified into four coarse categories:

1. **Nation-State**: State-sponsored actors engaged in cyber-espionage or sabotage.
2. **Cybercriminal**: Actors primarily motivated by financial gain.
3. **Hacktivist**: Actors motivated by political or social ideology.
4. **Other/Unknown**: Actors with unclear, mixed, or unclassified motivations.

**Labeling Strategy & Source Independence:**

MITRE ATT&CK does not include a structured motivation field; the framework deliberately omits attacker goals because the same tactics serve many different objectives. Labels were therefore derived primarily from MITRE group `description` text and country attribution, which usually make espionage versus financial motivation explicit.

CrowdStrike's 2026 Global Threat Report is used as an **independent cross-check**, not as the primary label source. Because the technique features that feed the model originate from MITRE, deriving all labels from MITRE alone would create circularity — the ground truth would be wholly internal to the feature-generating source. Consulting a structurally independent authority for ambiguous cases breaks that loop.

As a commercial threat-intelligence vendor, CrowdStrike's attributions may reflect a structural bias toward state-linkage, since their business model depends on clients perceiving threats as sophisticated and geopolitically motivated. Where their categorization conflicted with open-source reporting, the more conservative label was applied. Additional non-commercial sources will be incorporated in later iterations to further reduce single-vendor dependency.

### Handling Missing Data

To maintain dataset integrity without introducing bias through imputation:

- **Unknown Categories:** Any actor or technique metadata that could not be verified against the chosen source or was missing from the STIX data is explicitly labeled as **"Unknown"** and included in the **"Other"** category.
- **Rationale:** This approach preserves the original data structure and prevents the model from learning spurious correlations based on assumed or imputed values. It also provides a clear signal to the model that "lack of information" is itself a data point.

## 5. Data Splitting & Leakage Prevention

### Splitting Strategy

- **Method:** `StratifiedGroupKFold` (5 splits).
- **Groups:** `actor_id`.
- **Rationale:** Prevents "actor-level leakage" where similar actors appear in both train and test sets. Ensures the model generalizes to **unseen** actors.

### Preprocessing Pipeline

- All preprocessing (scaling, encoding) is wrapped in a scikit-learn `Pipeline`.
- **Critical Rule:** No data is fit on the full dataset before splitting. All transformers are fit only on the training fold to prevent data leakage.

## 6. Reproducibility

### Data, Dependencies and Labeling

- **Pinned Version:** MITRE ATT&CK STIX v19.2 (Enterprise), released August 5, 2026.
- **Checksums:** All raw files verified via SHA-256 in `data/raw/MANIFEST.md`. For the enterprise domain: `sha256:dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4`.
- **Dependencies:** Exact versions pinned in `requirements.txt` (e.g., `scikit-learn==1.7.2`). Developed on Python 3.10.6.
- **Seeds:** `random_state=42` applied to all splits and model initializations.
- **Labeling Source:** Primary: MITRE group descriptions and country attribution. Cross-check: CrowdStrike 2026 Global Threat Report. Specific actor-to-category assignments are documented row-by-row in `data/processed/actor_categories.csv`, including a `source_note` column recording the evidence for each decision (the MITRE group ID or description text, and the CrowdStrike page or section where it was consulted).
- **Nomenclature Mapping:** Because CrowdStrike and MITRE use different group naming conventions (e.g., CrowdStrike's `FANCY BEAR` corresponds to MITRE's `G0007 / APT28`), a `crowdstrike_to_mitre_map.csv` lookup file will resolve labeling sources to STIX actor IDs before merging.

### Reproducing the environment and data

- See **Quick Start** above.


## 7. Limitations & Future Iterations

- **Single-Source Dependency:** The current model relies exclusively on MITRE ATT&CK data for technique features. It cannot account for temporal patterns (e.g., time of day or seasonality), specific victim organizations, or the nature of compromised data. Later iterations will expand to a multi-source design incorporating incident and victim-context data to address these variables.

- **Label Circularity Risk:** Because coarse-category labels are derived primarily from MITRE group descriptions while technique features also originate from MITRE, ground truth and features share a common source. CrowdStrike's 2026 Global Threat Report is used as an independent cross-check for ambiguous cases to mitigate this, but residual dependence remains. Additional non-commercial labeling sources will be introduced in later iterations to reduce single-vendor influence further.

- **Vendor Attribution Bias:** Commercial threat-intelligence vendors have structural incentives to frame adversaries as sophisticated and state-linked. Where CrowdStrike categorizations conflicted with open-source reporting, the more conservative label was applied. This mitigation is partial, not complete, and should be weighed when interpreting category-level results.

- **Exposure Bias in Actor Coverage:** An actor's number of documented technique relationships correlates with media and vendor attention rather than operational capability. Well-reported groups are over-represented in training data; newer, less-publicized, or less-successful actors may be under-represented or excluded entirely by the ≥4 relationship threshold. Reported Tier 2 metrics therefore reflect performance on well-documented actors and should not be read as general attribution accuracy.

- **Class Imbalance in Coarse Categories:** Nation-state and cybercriminal categories are expected to dominate the dataset, while hacktivist groups are sparsely represented in MITRE ATT&CK. Class counts will be reported alongside evaluation metrics; if any category falls below a viable training threshold, it will be consolidated into Other/Unknown rather than trained as a distinct class.

- **Scalability:** The current CSV-based infrastructure is appropriate for this dataset size but will require a relational database and a name-resolution layer as additional sources are integrated.
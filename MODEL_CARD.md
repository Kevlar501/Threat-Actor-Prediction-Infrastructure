# Model Card: Tier 1 Threat Actor Category Classifier

## Model Details
- **Model:** L2-regularised logistic regression (scikit-learn 1.7.2), version 2, 23 December 2026.
- **Author:** Kevin Casey-Sawyer (SETU HDipSc, Data Handling and Infrastructure for AI).
- **Files:** `results/champion/model.joblib` and `metadata.json` (load with `model_utils.py` available).
- **Selected hyperparameters:** penalty L2, C = 1, `min_count` = 2.
- **Previous version:** v1 (L1, C = 10, `min_count` = 1, 172 actors), kept in the MLflow Model Registry for rollback.

## Intended Use
- **Intended users:** SOC and threat-intelligence analysts.
- **Intended use:** decision support. Given a set of ATT&CK techniques, it suggests the most likely category (Nation-State, Cybercriminal, Other/Unknown) as a starting hint.
- **Out of scope:** automated attribution, and any legal, diplomatic or public attribution decision based on its output alone.

## Architecture
A scikit-learn `Pipeline`: `MinFrequency` technique filter, then logistic regression (saga solver, `class_weight="balanced"`). Logistic regression was chosen in Milestone 3 under a one-standard-error rule, as random forest and naive Bayes scored within one standard deviation. v2 keeps all 385 techniques that pass the filter in each class, so it is less sparse, and harder to interpret, than v1 (61–71 per class).

## Most Influential Techniques (v2)
Largest positive coefficients, strongest first. These are learned associations, not proof of attribution.

| Class | Techniques |
|---|---|
| Cybercriminal | Remote Access Tools, Data Encrypted for Impact, Financial Theft, Malicious Link, Remote Desktop Software, Remote Desktop Protocol, SSH, Search Victim-Owned Websites |
| Nation-State | Exploitation for Client Execution, Hidden Window, Web Services, Archive via Utility, Security Account Manager, DLL, Malware, System Owner/User Discovery |
| Other/Unknown | Visual Basic, Template Injection, Exploitation for Privilege Escalation, Obfuscated Files or Information, DNS, SMB/Windows Admin Shares, Non-Application Layer Protocol, Msiexec |

## Training Data
- **Source:** MITRE ATT&CK Enterprise STIX v19.2 (SHA-256 pinned).
- **Size:** 172 active actors and 20 unattributed campaigns, with 498 binary technique features.
- **Classes:** Nation-State 95, Other/Unknown 51, Cybercriminal 46.
- **Labels:** from MITRE descriptions under one written rule (see README Section 4). Drafted with an AI assistant and reviewed.

## Evaluation Methodology
Nested cross-validation using the same 5 saved actor folds for v1 and v2, with a 3-fold grid search scored on macro-F1. Campaigns are only used for training, never for validation or testing.

## Performance
| Model | Macro-F1 (mean ± std) | Accuracy |
|---|---|---|
| **v2 (served)** | **0.589 ± 0.077** | **0.605** |
| v1 | 0.528 ± 0.062 | 0.553 |
| Technique-count baseline (172 actors) | 0.394 ± 0.072 | 0.449 |
| Majority-class baseline (172 actors) | 0.221 ± 0.002 | 0.494 |

The v2 gain is smaller than the fold-to-fold spread, so it is not conclusive.

**Per-class recall (v2):** Nation-State 0.61, Cybercriminal 0.49, Other/Unknown 0.71.

| Documented techniques | Actors | v2 accuracy |
|---|---|---|
| 1–3 | 12 | 0.58 |
| 4–29 | 99 | 0.53 |
| 30 or more | 61 | 0.74 |

## Limitations
- **Sink class:** Other/Unknown is over-predicted (70 predictions for 44 true members).
- **Documentation volume:** performance depends on how much has been published about an actor.
- **Label–feature overlap:** techniques such as Financial Theft and Data Encrypted for Impact nearly restate the Cybercriminal definition.
- **Motive vs behaviour:** techniques describe *how* an actor operates, not *who* sponsors it or *why*.
- **Single source:** features and labels both come from MITRE; labels are not independently verified.
- **Small extension:** only 3 of the 20 added campaigns are Cybercriminal.

## Ethical Considerations & Appropriate Use
A wrong attribution, especially to a state, could inform diplomatic, legal or defensive decisions. Outputs are hints, not findings, and must be confirmed by an analyst with independent evidence. MITRE's attributions draw mainly on US government and Western vendor reporting. The model contains no data about victims or private individuals.

## How to Use
Start the API (see README, Step 6) and send ATT&CK technique IDs to `/predict`:
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/predict -ContentType 'application/json' -Body '{"techniques":["T1566.001","T1059.001","T1486"]}'
```
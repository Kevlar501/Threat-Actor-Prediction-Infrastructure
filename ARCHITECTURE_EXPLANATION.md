# Architecture Explanation

A plain-language guide to how the Threat Actor Attack Prediction System works.

![System architecture](figures/architecture.png)

## The system in one line
Data in, clean it, train, pick a version, serve it.

## What it does
Given a list of MITRE ATT&CK techniques (methods an attacker used), it suggests whether the actor looks **Nation-State**, **Cybercriminal** or **Other/Unknown**. It is a hint for an analyst, not proof of who carried out an attack.

## Stage 1: Data pipeline

| File | What it does | Produces |
|---|---|---|
| `fetch_mitre.py` | Downloads ATT&CK v19.2 and checks its SHA-256 fingerprint | `data/raw/` |
| `transform_data.py` | Turns the raw JSON into tables, with one row per actor and one 0/1 column per technique | `data/processed/`, `data/features/features.csv` |
| `apply_label_rule.py` | One-off script that applied the written labelling rule to flagged labels | Updated labels |
| `prepare_dataset.py` | Validates and cleans the data | `model_table.csv` (172 actors) |
| `split_data.py` | Assigns each actor to one of 5 test folds | `folds.csv` |
| `eda.py` | Statistics and charts | `figures/` |

## Stage 2: Training

| File | What it does |
|---|---|
| `model_utils.py` | Custom technique filter used inside the models |
| `train.py` | Compares five models using nested cross-validation and logs them to MLflow |
| `error_analysis.py` | Examines the mistakes of the selected model |

**Nested cross-validation** means settings are chosen using only the training actors, then scored on actors the model has not seen.

## Stage 3: Retraining and versions

| File | What it does |
|---|---|
| `data/extended/campaign_labels.csv` | 20 extra ATT&CK campaigns, with labels and reasons |
| `retrain.py` | Trains v1 (actors) and v2 (actors and campaigns), compares them, and registers both |
| `mlflow.db` | Local record of runs and model versions (not stored in Git) |
| `results/champion/` | The model currently being served |

- **Fair test:** both versions use the same test folds, and campaigns are only used for training.
- **Promotion:** v2 goes live only if its macro-F1 is at least equal to v1's. It scored 0.589 against 0.528, a gain too small to be conclusive.
- **Rollback:** `python retrain.py --rollback`, then restart the service.

## Stage 4: Inference service

| File | What it does |
|---|---|
| `serve/app.py` | FastAPI service that loads the champion and answers requests |
| `serve/build_technique_map.py` | Creates the map from IDs such as `T1486` to model columns |
| `serve/technique_map.json` | That map |
| `serve/requirements.txt` | Library versions used in the container |
| `Dockerfile` | Recipe for the API image |
| `.dockerignore` | Keeps unneeded files out of the image |
| `docker-compose.yml` | Starts the API copies and Nginx together |
| `serve/nginx.conf` | Shares requests between the API copies |
| `serve/load_test.py` | Measures speed and errors under load |

### What happens to one request
1. You send technique IDs to `http://127.0.0.1:8080/predict`.
2. Nginx passes the request to one of the API copies.
3. The API converts the IDs into a row of 0s and 1s and notes any it does not know.
4. The champion model calculates a probability for each category.
5. You receive the prediction, probabilities and model version.

The model is loaded only when a container starts, so a version change needs a restart.

## Secondary task
`profile_match.py` ranks known actors by how similar their techniques are to a given set. It is not part of the API. It identifies actors well from their own documented techniques, but not reliably from real campaigns (9% correct first on 22 campaigns).

## Key terms

| Term | Meaning |
|---|---|
| **Feature** | One input column: did the actor use this technique? |
| **Fold** | One of the 5 groups that takes a turn as the test set |
| **Macro-F1** | A score from 0 to 1 that weights all three categories equally |
| **Model registry** | A catalogue of saved model versions |
| **Champion** | The version marked as live |
| **Image / container** | A packaged application / a running copy of it |

## How to run it
See the Quick Start in `README.md`.

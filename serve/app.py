"""Inference API for the champion Tier 1 model.

Loads champion/model.joblib and champion/metadata.json once at startup, so a
promotion or rollback takes effect after a restart. Only load models you built
yourself: joblib files can run code when loaded.
"""
import json
import os
import socket
from pathlib import Path

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

CHAMPION = Path(os.getenv("CHAMPION_DIR", "results/champion"))
MAP_FILE = Path(os.getenv("TECHNIQUE_MAP", "serve/technique_map.json"))

meta = json.loads((CHAMPION / "metadata.json").read_text(encoding="utf-8"))
model = joblib.load(CHAMPION / "model.joblib")
column = {stix_id: i for i, stix_id in enumerate(meta["features"])}
technique_map = json.loads(MAP_FILE.read_text(encoding="utf-8"))  # T-code -> STIX id

app = FastAPI(title="Threat actor category API")


class PredictRequest(BaseModel):
    techniques: list[str] = Field(min_length=1, max_length=1000,
                                  examples=[["T1566.001", "T1059.001", "T1486"]])


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/model-info")
def model_info():
    return {"version": meta["version"], "training_data": meta["training_data"],
            "n_features": len(column), "classes": meta["classes"]}


@app.post("/predict")
def predict(request: PredictRequest, response: Response):
    x = np.zeros((1, len(column)), dtype=int)
    used, unknown = [], []
    for code in dict.fromkeys(t.strip().upper() for t in request.techniques):
        index = column.get(technique_map.get(code))
        if index is None:
            unknown.append(code)
        else:
            x[0, index] = 1
            used.append(code)
    if not used:
        raise HTTPException(422, {"error": "no technique is known to the model",
                                  "unknown": unknown})
    probabilities = model.predict_proba(x)[0]
    response.headers["X-Served-By"] = socket.gethostname()
    return {"prediction": str(model.classes_[probabilities.argmax()]),
            "probabilities": {str(c): round(float(p), 4)
                              for c, p in zip(model.classes_, probabilities)},
            "model_version": meta["version"], "used": used, "unknown": unknown}

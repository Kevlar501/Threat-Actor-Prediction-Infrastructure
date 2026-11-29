"""Custom pipeline components shared by train.py and later analysis scripts.

Kept in their own module so a saved model (results/final_model.joblib) can be
loaded by any script with `import model_utils` available.
"""
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin


class MinFrequency(BaseEstimator, TransformerMixin):
    """Keep techniques used by at least `min_count` actors in the training data."""

    def __init__(self, min_count=1):
        self.min_count = min_count

    def fit(self, X, y=None):
        self.support_ = np.asarray(X).sum(axis=0) >= self.min_count
        return self

    def transform(self, X):
        return np.asarray(X)[:, self.support_]


def technique_count(X):
    """Number of documented techniques per actor (single feature)."""
    return np.asarray(X).sum(axis=1, keepdims=True)

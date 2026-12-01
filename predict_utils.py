"""Helpers for the 'Test the model' tab of the demo app."""
import numpy as np
import pandas as pd


def representative_values(xb_row, edges):
    """One raw value per feature that falls INSIDE the given histogram bin (the middle of the bin; outer bins get a value
    5% beyond the outermost edge), so that bin_data(values) == xb_row even after the app rounds to 4 decimals.
    (The test set only stores binned data, so these are approximate values, not the original ones.)"""
    vals = []
    for b, e in zip(xb_row, edges):
        e, b = np.asarray(e, dtype=float), int(b)
        if b == 0:
            v = e[0] - max(abs(e[0]) * 0.05, 1.0)
        elif b >= len(e):
            v = e[-1] + max(abs(e[-1]) * 0.05, 1.0)
        else:
            v = (e[b - 1] + e[b]) / 2.0
        vals.append(float(v))
    return np.array(vals)


def predict_frame(model, df):
    """Predict for a DataFrame that has the model's feature columns (names are stripped of stray spaces).
    Returns (frame with predictions, probability matrix, number of rows skipped for NaN/inf values)."""
    df = df.copy()
    df.columns = df.columns.str.strip()
    missing = [f for f in model.features if f not in df.columns]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))
    X = df[model.features].apply(pd.to_numeric, errors="coerce").astype("float64")
    ok = np.isfinite(X.values).all(axis=1)
    if not ok.any():
        raise ValueError("No usable rows (all rows contain NaN/inf in the feature columns).")
    proba = model.predict_proba_raw(X.values[ok])
    out = df.loc[ok].copy()
    out["predicted_class"] = [model.classes[i] for i in proba.argmax(1)]
    out["confidence"] = proba.max(1).round(4)
    return out, proba, int((~ok).sum())

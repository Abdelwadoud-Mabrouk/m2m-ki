#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils import shuffle as sk_shuffle
import joblib


# -----------------------------
# Config via ENV
# -----------------------------
DATA_DIR = os.getenv("DATA_DIR", "./logs_stream")
OUT_DIR = os.getenv("OUT_DIR", "./outputs_multiclass")

# Balancing: True => exakt gleiche Samples pro Klasse pro Split
BALANCE = os.getenv("BALANCE", "1").strip().lower() in ("1", "true", "yes", "y")

# Ziel-Anzahlen pro Klasse pro Split (wie du willst)
TRAIN_PER_CLASS = int(os.getenv("TRAIN_PER_CLASS", "600"))
VAL_PER_CLASS   = int(os.getenv("VAL_PER_CLASS", "200"))
TEST_PER_CLASS  = int(os.getenv("TEST_PER_CLASS", "200"))

SEED = int(os.getenv("SEED", "42"))

CLASSES = ["benign", "burst", "delay", "spoof", "drift"]


NUM_FEATURES = [
    "iat_ms", "T", "RH",
    "d_iat", "abs_d_iat",
    "d_T", "abs_d_T",
    "d_RH", "abs_d_RH",
    "roll_iat_mean_10", "roll_iat_std_10",
    "roll_T_mean_10", "roll_T_std_10",
    "roll_RH_mean_10", "roll_RH_std_10",
]
CAT_FEATURES = ["protocol"]


@dataclass
class Split:
    train: pd.DataFrame
    val: pd.DataFrame
    test: pd.DataFrame


# -----------------------------
# IO
# -----------------------------
def read_all_csv(data_dir: str) -> pd.DataFrame:
    p = Path(data_dir)
    paths = sorted(p.glob("*.csv"))
    if not paths:
        raise FileNotFoundError(f"No .csv files found in {data_dir}")

    dfs = []
    for fp in paths:
        df = pd.read_csv(fp)
        df["_source_file"] = fp.name
        dfs.append(df)

    df = pd.concat(dfs, ignore_index=True)

    # normalize
    df["protocol"] = df["protocol"].astype(str).str.strip().str.lower()
    df["run_id"] = df["run_id"].astype(str).str.strip()
    df["label_msg"] = df["label_msg"].astype(str).str.strip().str.lower()

    # Keep only known classes (safety)
    df = df[df["label_msg"].isin(CLASSES)].copy()

    return df


# -----------------------------
# Run label (one label per run_id)
# -----------------------------
def _run_level_table(df: pd.DataFrame) -> pd.DataFrame:
    """
    For each run_id, determine one run_label:
    - If run contains any non-benign labels -> the non-benign label with highest count (usually exactly one)
    - Else benign
    """
    rows = []
    for run_id, g in df.groupby("run_id", sort=False):
        proto = str(g["protocol"].iloc[0])
        vc = g["label_msg"].value_counts().to_dict()
        non_benign = {k: v for k, v in vc.items() if k != "benign"}
        if non_benign:
            run_label = max(non_benign.items(), key=lambda kv: kv[1])[0]
        else:
            run_label = "benign"
        rows.append({"run_id": run_id, "protocol": proto, "run_label": run_label})
    return pd.DataFrame(rows)


# -----------------------------
# Feature Engineering
# -----------------------------
def add_features(df: pd.DataFrame, window: int = 10) -> pd.DataFrame:
    df = df.copy()

    # Ensure numeric
    for c in ["iat_ms", "T", "RH", "seq"]:
        if c in df.columns:
            df[c] = pd.to_numeric(df[c], errors="coerce")

    # Basic diffs per run_id
    g = df.groupby("run_id", sort=False)

    df["d_iat"] = g["iat_ms"].diff()
    df["d_T"] = g["T"].diff()
    df["d_RH"] = g["RH"].diff()

    df["abs_d_iat"] = df["d_iat"].abs()
    df["abs_d_T"] = df["d_T"].abs()
    df["abs_d_RH"] = df["d_RH"].abs()

    # Causal rolling statistics per run_id. min_periods=1 avoids using
    # future observations to fill the first rows of a stream.
    w = int(window)

    df["roll_iat_mean_10"] = g["iat_ms"].rolling(w, min_periods=1).mean().reset_index(level=0, drop=True)
    df["roll_iat_std_10"]  = g["iat_ms"].rolling(w, min_periods=1).std().reset_index(level=0, drop=True)

    df["roll_T_mean_10"] = g["T"].rolling(w, min_periods=1).mean().reset_index(level=0, drop=True)
    df["roll_T_std_10"]  = g["T"].rolling(w, min_periods=1).std().reset_index(level=0, drop=True)

    df["roll_RH_mean_10"] = g["RH"].rolling(w, min_periods=1).mean().reset_index(level=0, drop=True)
    df["roll_RH_std_10"]  = g["RH"].rolling(w, min_periods=1).std().reset_index(level=0, drop=True)

    # First differences and one-sample standard deviations are undefined.
    # Fill them with zero without looking ahead in the stream.
    df["d_iat"] = df["d_iat"].fillna(0.0)
    df["d_T"]   = df["d_T"].fillna(0.0)
    df["d_RH"]  = df["d_RH"].fillna(0.0)

    df["roll_iat_mean_10"] = df["roll_iat_mean_10"].fillna(df["iat_ms"])
    df["roll_iat_std_10"]  = df["roll_iat_std_10"].fillna(0.0)

    df["roll_T_mean_10"] = df["roll_T_mean_10"].fillna(df["T"])
    df["roll_T_std_10"]  = df["roll_T_std_10"].fillna(0.0)

    df["roll_RH_mean_10"] = df["roll_RH_mean_10"].fillna(df["RH"])
    df["roll_RH_std_10"]  = df["roll_RH_std_10"].fillna(0.0)

    # Drop rows with missing essentials
    df = df.dropna(subset=["iat_ms", "T", "RH", "label_msg", "protocol", "run_id"])

    return df


# -----------------------------
# Fair split: exactly 3/1/1 runs per class
# -----------------------------
def split_by_run_id_fixed_3_1_1(df: pd.DataFrame, seed: int = 42) -> Split:
    run_df = _run_level_table(df)

    # Collect run_ids per class
    runs_by_class: Dict[str, List[str]] = {c: [] for c in CLASSES}
    for _, r in run_df.iterrows():
        runs_by_class[r["run_label"]].append(r["run_id"])

    # Check we have enough runs per class
    missing = {c: len(runs_by_class[c]) for c in CLASSES if len(runs_by_class[c]) < 5}
    if missing:
        raise ValueError(
            "Nicht genug Runs pro Klasse für 3/1/1-Split. Benötigt: 5 Runs pro Klasse.\n"
            f"Aktuell: {missing}\n"
            "Fix: Erzeuge fehlende Runs (z.B. benign_002..005) für MQTT & OPCUA."
        )

    rng = np.random.RandomState(seed)

    train_runs, val_runs, test_runs = set(), set(), set()

    for cls in CLASSES:
        rr = runs_by_class[cls].copy()
        rng.shuffle(rr)
        # exactly 5 used (if more exist, we still pick first 5 for fairness)
        rr = rr[:5]

        train_runs.update(rr[:3])
        val_runs.update(rr[3:4])
        test_runs.update(rr[4:5])

    train = df[df["run_id"].isin(train_runs)].copy()
    val   = df[df["run_id"].isin(val_runs)].copy()
    test  = df[df["run_id"].isin(test_runs)].copy()

    return Split(train=train, val=val, test=test)


def balance_split(split_df: pd.DataFrame, per_class: int, seed: int) -> pd.DataFrame:
    """
    Downsample each class to exactly per_class rows.
    If a class has fewer rows than required -> raise (shouldn't happen with your 1000-row runs).
    """
    parts = []
    for cls in CLASSES:
        g = split_df[split_df["label_msg"] == cls]
        if len(g) < per_class:
            raise ValueError(f"Not enough samples for class '{cls}': {len(g)} < {per_class}")
        parts.append(g.sample(n=per_class, random_state=seed))
    out = pd.concat(parts, ignore_index=True)
    out = sk_shuffle(out, random_state=seed).reset_index(drop=True)
    return out


# -----------------------------
# Model
# -----------------------------
def make_model(seed: int = 42) -> Pipeline:
    pre = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), NUM_FEATURES),
            ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_FEATURES),
        ],
        remainder="drop",
    )

    clf = RandomForestClassifier(
        n_estimators=400,
        random_state=seed,
        n_jobs=-1,
        class_weight="balanced_subsample",
        max_depth=None,
        min_samples_leaf=2,
    )

    return Pipeline([("pre", pre), ("clf", clf)])


def save_report(out_path: Path, y_true: np.ndarray, y_pred: np.ndarray, labels: List[str], extra: Dict):
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    rep = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    macro_f1 = f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)

    payload = {
        "labels": labels,
        "confusion_matrix": cm.tolist(),
        "classification_report": rep,
        "macro_f1": float(macro_f1),
        "extra": extra,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def print_split_stats(tag: str, df: pd.DataFrame):
    vc = df["label_msg"].value_counts().to_dict()
    print(f"{tag}: n={len(df)} | labels={vc}")


def fit_eval_save(df: pd.DataFrame, out_dir: Path, tag: str, seed: int,
                 external_df: Optional[pd.DataFrame] = None, external_tag: Optional[str] = None):
    split = split_by_run_id_fixed_3_1_1(df, seed=seed)

    if BALANCE:
        split.train = balance_split(split.train, TRAIN_PER_CLASS, seed=seed)
        split.val   = balance_split(split.val,   VAL_PER_CLASS,   seed=seed + 1)
        split.test  = balance_split(split.test,  TEST_PER_CLASS,  seed=seed + 2)

    print_split_stats(f"{tag} | train", split.train)
    print_split_stats(f"{tag} | val  ", split.val)
    print_split_stats(f"{tag} | test ", split.test)

    model = make_model(seed=seed)

    X_train = split.train[NUM_FEATURES + CAT_FEATURES]
    y_train = split.train["label_msg"].to_numpy()

    X_val = split.val[NUM_FEATURES + CAT_FEATURES]
    y_val = split.val["label_msg"].to_numpy()

    X_test = split.test[NUM_FEATURES + CAT_FEATURES]
    y_test = split.test["label_msg"].to_numpy()

    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)

    report_path = out_dir / tag / f"report_{tag}.json"
    save_report(
        report_path,
        y_true=y_test,
        y_pred=y_pred,
        labels=CLASSES,
        extra={
            "seed": seed,
            "balance": BALANCE,
            "train_per_class": TRAIN_PER_CLASS if BALANCE else None,
            "val_per_class": VAL_PER_CLASS if BALANCE else None,
            "test_per_class": TEST_PER_CLASS if BALANCE else None,
            "num_features": NUM_FEATURES,
            "cat_features": CAT_FEATURES,
        },
    )

    cm = confusion_matrix(y_test, y_pred, labels=CLASSES)
    macro_f1 = f1_score(y_test, y_pred, labels=CLASSES, average="macro", zero_division=0)

    print(f"Report saved: {report_path}")
    print("Confusion Matrix (rows=true, cols=pred) labels:", CLASSES)
    print(cm)
    print(f"Macro-F1: {macro_f1:.4f}")

    model_path = out_dir / tag / f"model_{tag}.joblib"
    joblib.dump(model, model_path)
    print(f"Model saved: {model_path}")

    # Cross-protocol test (optional)
    if external_df is not None and external_tag:
        # Use the same balancing for external test
        ext = external_df.copy()
        # Build a "balanced test" from external data (200 per class)
        if BALANCE:
            ext_test = balance_split(ext, TEST_PER_CLASS, seed=seed + 99)
        else:
            ext_test = ext

        y_ext = ext_test["label_msg"].to_numpy()
        X_ext = ext_test[NUM_FEATURES + CAT_FEATURES]
        y_ext_pred = model.predict(X_ext)

        report_path2 = out_dir / tag / f"report_{tag}_testOn_{external_tag}.json"
        save_report(
            report_path2,
            y_true=y_ext,
            y_pred=y_ext_pred,
            labels=CLASSES,
            extra={
                "seed": seed,
                "balance": BALANCE,
                "note": f"Model trained on {tag}, tested on {external_tag}",
            },
        )
        cm2 = confusion_matrix(y_ext, y_ext_pred, labels=CLASSES)
        macro_f12 = f1_score(y_ext, y_ext_pred, labels=CLASSES, average="macro", zero_division=0)
        print(f"Report saved: {report_path2}")
        print("Confusion Matrix (rows=true, cols=pred) labels:", CLASSES)
        print(cm2)
        print(f"Macro-F1: {macro_f12:.4f}")


def main():
    print(f"DATA_DIR = {DATA_DIR}")
    print(f"OUT_DIR  = {OUT_DIR}")
    print("NUM features:", NUM_FEATURES)
    print("CAT features:", CAT_FEATURES)
    print("CLASSES:", CLASSES)
    print("BALANCE:", BALANCE)

    out_dir = Path(OUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    df = read_all_csv(DATA_DIR)
    df = add_features(df, window=10)

    df_opcua = df[df["protocol"] == "opcua"].copy()
    df_mqtt  = df[df["protocol"] == "mqtt"].copy()

    # sanity
    if df_opcua.empty:
        print("Skip opcua: no rows")
    if df_mqtt.empty:
        print("Skip mqtt: no rows")

    if not df_opcua.empty:
        print("\n=== Train/Eval: OPCUA only ===")
        fit_eval_save(
            df_opcua,
            out_dir=out_dir,
            tag="opcua",
            seed=SEED,
            external_df=df_mqtt if not df_mqtt.empty else None,
            external_tag="mqtt" if not df_mqtt.empty else None,
        )

    if not df_mqtt.empty:
        print("\n=== Train/Eval: MQTT only ===")
        fit_eval_save(
            df_mqtt,
            out_dir=out_dir,
            tag="mqtt",
            seed=SEED,
            external_df=df_opcua if not df_opcua.empty else None,
            external_tag="opcua" if not df_opcua.empty else None,
        )

    if (not df_opcua.empty) and (not df_mqtt.empty):
        print("\n=== Train/Eval: UNIFIED (OPC-UA + MQTT) ===")
        fit_eval_save(
            df,
            out_dir=out_dir,
            tag="unified",
            seed=SEED,
            external_df=None,
            external_tag=None,
        )

    print("\nDONE. Outputs in:", OUT_DIR)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run every reported Random Forest scenario and create publication artifacts."""
from __future__ import annotations

import argparse
import csv
import json
import platform
import statistics
import sys
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_recall_fscore_support)

from train_predict_supervised_multiclass import (
    CAT_FEATURES, CLASSES, NUM_FEATURES, add_features, balance_split,
    make_model, read_all_csv, split_by_run_id_fixed_3_1_1,
)

SCENARIOS = [
    ("mqtt_only", "MQTT only"),
    ("opcua_only", "OPC UA only"),
    ("unified", "Unified MQTT + OPC UA"),
    ("mqtt_to_opcua", "Cross-protocol MQTT to OPC UA"),
    ("opcua_to_mqtt", "Cross-protocol OPC UA to MQTT"),
]


def balanced_splits(df: pd.DataFrame, seed: int):
    split = split_by_run_id_fixed_3_1_1(df, seed)
    return (
        balance_split(split.train, 600, seed),
        balance_split(split.val, 200, seed + 1),
        balance_split(split.test, 200, seed + 2),
    )


def save_confusion(cm, label, stem: Path):
    for normalized, suffix in [(False, ""), (True, "_normalized")]:
        shown = cm.astype(float)
        if normalized:
            shown = np.divide(shown, shown.sum(axis=1, keepdims=True),
                              out=np.zeros_like(shown), where=shown.sum(axis=1, keepdims=True) != 0)
        fig, ax = plt.subplots(figsize=(6.4, 5.4))
        image = ax.imshow(shown, cmap="Blues", vmin=0, vmax=1 if normalized else None)
        fig.colorbar(image, ax=ax, fraction=.046, pad=.04)
        ax.set(xticks=range(5), yticks=range(5), xticklabels=CLASSES,
               yticklabels=CLASSES, xlabel="Predicted class", ylabel="True class",
               title=f"Confusion Matrix — {label}")
        plt.setp(ax.get_xticklabels(), rotation=30, ha="right")
        threshold = shown.max() / 2 if shown.size else 0
        for i in range(5):
            for j in range(5):
                text = f"{shown[i, j]:.2f}" if normalized else str(int(shown[i, j]))
                ax.text(j, i, text, ha="center", va="center",
                        color="white" if shown[i, j] > threshold else "black")
        fig.tight_layout()
        for ext in ("png", "pdf"):
            fig.savefig(stem.with_name(stem.name + suffix).with_suffix("." + ext), dpi=300, bbox_inches="tight")
        plt.close(fig)


def runtime_benchmark(model, X, repetitions=10):
    model.predict(X.iloc[: min(100, len(X))])
    values = []
    for _ in range(repetitions):
        start = time.perf_counter()
        model.predict(X)
        values.append(time.perf_counter() - start)
    median = statistics.median(values)
    return {"repetitions": repetitions, "samples_per_repetition": len(X),
            "total_prediction_time_seconds_median": median,
            "average_latency_seconds_per_sample": median / len(X),
            "throughput_samples_per_second": len(X) / median,
            "all_prediction_times_seconds": values,
            "note": "Batch prediction benchmark; not evidence of real-time capability."}


def evaluate(model, test, key, label, dirs):
    X = test[NUM_FEATURES + CAT_FEATURES]
    y = test["label_msg"].to_numpy()
    pred = model.predict(X)
    cm = confusion_matrix(y, pred, labels=CLASSES)
    report = classification_report(y, pred, labels=CLASSES, output_dict=True, zero_division=0)
    precision, recall, f1, _ = precision_recall_fscore_support(y, pred, average="macro", zero_division=0)
    summary = {"scenario": label, "accuracy": accuracy_score(y, pred),
               "macro_precision": precision, "macro_recall": recall, "macro_f1": f1,
               "evaluated_samples": len(y)}
    payload = {"labels": CLASSES, "confusion_matrix": cm.tolist(),
               "classification_report": report, "summary": summary}
    (dirs["metrics"] / f"classification_report_{key}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    rows = []
    for cls in CLASSES:
        rows.append({"class": cls, **{k: report[cls][k] for k in ("precision", "recall", "f1-score", "support")}})
    pd.DataFrame(rows).to_csv(dirs["metrics"] / f"classification_report_{key}.csv", index=False)
    save_confusion(cm, label, dirs["figures"] / f"confusion_matrix_{key}")
    return summary, runtime_benchmark(model, X)


def feature_importance(model, dirs):
    names = model.named_steps["pre"].get_feature_names_out()
    values = model.named_steps["clf"].feature_importances_
    frame = pd.DataFrame({"feature": names, "importance": values}).sort_values("importance", ascending=False)
    frame["feature"] = frame["feature"].str.replace(r"^(num__|cat__)", "", regex=True)
    frame.to_csv(dirs["metrics"] / "feature_importances_unified.csv", index=False)
    top = frame.head(10).iloc[::-1]
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    ax.barh(top["feature"], top["importance"], color="#356ca5")
    ax.set(xlabel="Mean decrease in impurity", title="Top-10 Feature Importances — Unified Model")
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(dirs["figures"] / f"feature_importance_unified_top10.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="logs_stream")
    parser.add_argument("--results-dir", default="results")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    root = Path(args.results_dir)
    dirs = {name: root / name for name in ("figures", "metrics", "models")}
    for directory in dirs.values(): directory.mkdir(parents=True, exist_ok=True)

    data = add_features(read_all_csv(args.data_dir), 10)
    mqtt, opcua = data[data.protocol == "mqtt"].copy(), data[data.protocol == "opcua"].copy()
    m_train, _, m_test = balanced_splits(mqtt, args.seed)
    o_train, _, o_test = balanced_splits(opcua, args.seed)
    u_train, _, u_test = balanced_splits(data, args.seed)
    definitions = {
        "mqtt_only": (m_train, m_test), "opcua_only": (o_train, o_test),
        "unified": (u_train, u_test), "mqtt_to_opcua": (m_train, balance_split(opcua, 200, args.seed + 99)),
        "opcua_to_mqtt": (o_train, balance_split(mqtt, 200, args.seed + 99)),
    }
    summaries, runtimes, models = [], {}, {}
    for key, label in SCENARIOS:
        train, test = definitions[key]
        model = make_model(args.seed)
        model.fit(train[NUM_FEATURES + CAT_FEATURES], train.label_msg)
        models[key] = model
        joblib.dump(model, dirs["models"] / f"model_{key}.joblib")
        summary, runtime = evaluate(model, test, key, label, dirs)
        summaries.append(summary); runtimes[key] = runtime
    pd.DataFrame(summaries).to_csv(dirs["metrics"] / "summary.csv", index=False)
    (dirs["metrics"] / "summary.json").write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    (dirs["metrics"] / "runtime.json").write_text(json.dumps(runtimes, indent=2), encoding="utf-8")
    feature_importance(models["unified"], dirs)
    environment = {"os": platform.platform(), "architecture": platform.machine(),
                   "python": sys.version.split()[0], "numpy": np.__version__,
                   "pandas": pd.__version__, "scikit_learn": sklearn.__version__,
                   "matplotlib": matplotlib.__version__, "seed": args.seed}
    (root / "environment.json").write_text(json.dumps(environment, indent=2), encoding="utf-8")
    print(pd.DataFrame(summaries).to_string(index=False))


if __name__ == "__main__":
    main()

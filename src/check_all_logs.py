#!/usr/bin/env python3
import argparse
from pathlib import Path
import pandas as pd

REQUIRED_COLS = ["ts_src","ts_recv","iat_ms","seq","T","RH","protocol","run_id","label_msg"]

ATTACK_LABELS = {"burst","delay","spoof","drift"}  # benign ist extra

def load_csv(p: Path) -> pd.DataFrame:
    df = pd.read_csv(p)
    return df

def q(df, col, qv):
    return float(df[col].quantile(qv))

def summarize_one(path: Path):
    df = load_csv(path)
    problems = []

    # columns
    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        problems.append(f"Missing columns: {missing}")
        return {"file": str(path), "ok": False, "problems": problems}

    # basic
    n = len(df)
    labels = df["label_msg"].astype(str).str.lower().value_counts().to_dict()
    protos = df["protocol"].astype(str).str.lower().unique().tolist()
    run_ids = df["run_id"].astype(str).unique().tolist()

    if len(protos) != 1:
        problems.append(f"protocol not unique: {protos}")
    if len(run_ids) != 1:
        problems.append(f"run_id not unique: {run_ids}")

    # label sanity
    label_set = set(labels.keys())
    unknown = label_set - (ATTACK_LABELS | {"benign"})
    if unknown:
        problems.append(f"Unknown labels found: {sorted(unknown)}")

    # attack block check (if any non-benign)
    attack_idx = df.index[df["label_msg"].astype(str).str.lower() != "benign"].to_list()
    block_info = "NONE"
    if attack_idx:
        a0, a1 = min(attack_idx), max(attack_idx)
        block_len = len(attack_idx)
        # contiguous?
        contiguous = (a1 - a0 + 1) == block_len
        block_info = f"{a0}->{a1} len={block_len} contiguous={contiguous}"
        if not contiguous:
            problems.append("Attack labels are NOT one contiguous block (model might learn weird patterns).")

        # should usually be exactly 200 for your design
        if block_len not in (200,):
            problems.append(f"Attack block length != 200 (found {block_len}).")

        # should be only ONE attack label type inside the block
        attack_types = set(df.loc[a0:a1, "label_msg"].astype(str).str.lower().unique().tolist()) - {"benign"}
        if len(attack_types) != 1:
            problems.append(f"More than one attack type inside block: {sorted(attack_types)}")

    # iat stats
    df["label_msg"] = df["label_msg"].astype(str).str.lower()
    stats = {}
    for lab, g in df.groupby("label_msg"):
        stats[lab] = {
            "n": int(len(g)),
            "iat_med": float(g["iat_ms"].median()),
            "iat_q05": q(g, "iat_ms", 0.05),
            "iat_q95": q(g, "iat_ms", 0.95),
        }

    # value sanity
    if (df["iat_ms"] < 0).any():
        problems.append("iat_ms has negative values.")
    if df["seq"].isna().any():
        problems.append("seq has NaN.")
    if df["T"].isna().any() or df["RH"].isna().any():
        problems.append("T/RH has NaN.")

    # expected behavior per attack (soft checks)
    # - burst: iat must be much smaller than benign
    # - delay: iat must be much larger than benign
    # - spoof: iat similar, but T/RH range larger
    # - drift: iat similar, but T (and/or RH) changes more smoothly (harder to assert, we just check range a bit)
    tmin, tmax = float(df["T"].min()), float(df["T"].max())
    rhmin, rhmax = float(df["RH"].min()), float(df["RH"].max())
    ranges = {"T_range": (tmin, tmax), "RH_range": (rhmin, rhmax)}

    benign_med = stats.get("benign", {}).get("iat_med", None)

    attack_labels_present = [l for l in stats.keys() if l in ATTACK_LABELS]
    if attack_labels_present and benign_med is not None:
        al = attack_labels_present[0]
        attack_med = stats[al]["iat_med"]

        if al == "burst" and not (attack_med < benign_med * 0.6):
            problems.append(f"burst check failed: attack iat_med={attack_med:.3f} not much smaller than benign {benign_med:.3f}")
        if al == "delay" and not (attack_med > benign_med * 1.8):
            problems.append(f"delay check failed: attack iat_med={attack_med:.3f} not much larger than benign {benign_med:.3f}")
        if al == "spoof":
            # spoof: timing similar
            if abs(attack_med - benign_med) > benign_med * 0.2:
                problems.append(f"spoof timing check failed: attack iat_med={attack_med:.3f} too different from benign {benign_med:.3f}")
            # spoof: content range should be larger
            if (tmax - tmin) < 8.0 and (rhmax - rhmin) < 20.0:
                problems.append("spoof content range check failed: T/RH range not significantly larger.")
        if al == "drift":
            # drift: timing similar
            if abs(attack_med - benign_med) > benign_med * 0.2:
                problems.append(f"drift timing check failed: attack iat_med={attack_med:.3f} too different from benign {benign_med:.3f}")

    ok = len(problems) == 0
    return {
        "file": str(path),
        "ok": ok,
        "rows": n,
        "protocols": protos,
        "run_ids": run_ids,
        "labels": labels,
        "block": block_info,
        "iat_stats": stats,
        "ranges": ranges,
        "problems": problems
    }

def main():
    ap = argparse.ArgumentParser(description="Check all logs for correctness (content + timing).")
    ap.add_argument("--dir", default="logs_stream", help="Logs directory (default: logs_stream)")
    ap.add_argument("--pattern", default="*.csv", help="Glob pattern (default: *.csv)")
    ap.add_argument("--only", default="", help="Filter substring, e.g. mqtt_attack_ or opcua_")
    args = ap.parse_args()

    root = Path(args.dir)
    files = sorted(root.glob(args.pattern))
    if args.only:
        files = [f for f in files if args.only in f.name]

    if not files:
        print(f"❌ No files found in {root} with pattern {args.pattern}")
        return

    print(f"Found {len(files)} files in {root}")
    bad = 0

    for f in files:
        r = summarize_one(f)
        status = "✅" if r["ok"] else "❌"
        print(f"\n== {r['file']} ==")
        print(f"{status} rows: {r.get('rows')}")
        print("protocol:", r.get("protocols"))
        print("run_id:  ", r.get("run_ids"))
        print("labels:  ", r.get("labels"))
        print("block:   ", r.get("block"))

        stats = r.get("iat_stats", {})
        if stats:
            med = {k: round(v["iat_med"], 3) for k,v in stats.items()}
            q05 = {k: round(v["iat_q05"], 3) for k,v in stats.items()}
            q95 = {k: round(v["iat_q95"], 3) for k,v in stats.items()}
            print("iat_ms median:", med)
            print("iat_ms q05:   ", q05)
            print("iat_ms q95:   ", q95)

        ranges = r.get("ranges", {})
        if ranges:
            tmin, tmax = ranges["T_range"]
            rhmin, rhmax = ranges["RH_range"]
            print(f"T range:  {tmin:.2f} -> {tmax:.2f}")
            print(f"RH range: {rhmin:.2f} -> {rhmax:.2f}")

        if not r["ok"]:
            bad += 1
            for p in r["problems"]:
                print("  -", p)

    print(f"\nDONE. OK={len(files)-bad} | FAIL={bad}")

if __name__ == "__main__":
    main()
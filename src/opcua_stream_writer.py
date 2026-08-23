import argparse
import csv
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml
from opcua import Client, ua


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def open_csv_writer(csv_path: str):
    p = Path(csv_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    f = open(p, "w", newline="", encoding="utf-8")
    w = csv.writer(f)
    w.writerow(["ts_src","ts_recv","iat_ms","seq","T","RH","protocol","run_id","label_msg"])
    return w, f, p


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("--stream", default=None, help="Optional override, z.B. data/stream_benign.csv")
    args = ap.parse_args()

    cfg = load_config(args.config)

    endpoint = cfg["opc"]["endpoint"]
    node_ids = cfg["opc"]["node_ids"]
    run_id = cfg["run_id"]

    stream_csv = args.stream or cfg.get("stream_csv")
    if not stream_csv:
        raise RuntimeError("Missing stream_csv in config or --stream argument")

    log_path = cfg.get("log_path", f"logs/{run_id}.csv")

    tls = cfg.get("tls", {})
    cert_path = tls.get("cert")
    key_path = tls.get("key")

    w, f, out_path = open_csv_writer(log_path)

    c = Client(endpoint)
    c.application_uri = "urn:opcua-stream-writer"
    c.timeout = float(cfg.get("timeout_s", 4.0))

    # Wichtig: Wir nutzen dieselbe TLS-Variante, die bei dir “alt” funktioniert hat:
    # Basic256Sha256,SignAndEncrypt,<cert>,<key>
    if cert_path and key_path:
        sec = f"Basic256Sha256,SignAndEncrypt,{cert_path},{key_path}"
        c.set_security_string(sec)

    print(f"[OPC STREAM WRITER] Connect {endpoint}")
    c.connect()
    print("[OPC STREAM WRITER] Connected.")

    nT = c.get_node(node_ids["temperature"])
    nH = c.get_node(node_ids["humidity"])

    # Stream laden
    rows = []
    with open(stream_csv, "r", encoding="utf-8") as f_in:
        r = csv.DictReader(f_in)
        for row in r:
            rows.append(row)
    if not rows:
        raise RuntimeError(f"Stream file empty: {stream_csv}")

    print(f"[OPC STREAM WRITER] Loaded {len(rows)} rows from {stream_csv}")
    print(f"[OPC STREAM WRITER] CSV -> {out_path}")

    t0 = time.perf_counter()
    last_recv = None

    try:
        for row in rows:
            seq = int(row["seq"])
            t_rel = float(row["t_rel_s"])
            T = float(row["T"])
            RH = float(row["RH"])
            label_msg = row.get("label_msg", "")

            # schedule
            target = t0 + t_rel
            sleep_s = target - time.perf_counter()
            if sleep_s > 0:
                time.sleep(sleep_s)

            ts_src = time.time()

            ts = datetime.now(timezone.utc)
            dvT = ua.DataValue(ua.Variant(T, ua.VariantType.Double))
            dvT.SourceTimestamp = ts
            dvH = ua.DataValue(ua.Variant(RH, ua.VariantType.Double))
            dvH.SourceTimestamp = ts

            nT.set_value(dvT)
            nH.set_value(dvH)

            ts_recv = time.time()
            iat_ms = 0.0 if last_recv is None else (ts_recv - last_recv) * 1000.0
            last_recv = ts_recv

            w.writerow([f"{ts_src:.6f}", f"{ts_recv:.6f}", f"{iat_ms:.3f}", seq,
                        f"{T:.3f}", f"{RH:.3f}", "opcua", run_id, label_msg])

        print("[OPC STREAM WRITER] Done.")
    finally:
        f.close()
        c.disconnect()
        print("[OPC STREAM WRITER] Disconnected.")


if __name__ == "__main__":
    main()

import argparse
import csv
import json
import time
from pathlib import Path

import yaml
import paho.mqtt.client as mqtt


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("--stream", default=None, help="Optional override, z.B. data/stream_benign.csv")
    args = ap.parse_args()

    cfg = load_config(args.config)

    broker_host = cfg["broker_host"]
    broker_port = int(cfg.get("broker_port", 8883))
    topic = cfg["topic"]
    qos = int(cfg.get("qos", 1))

    stream_csv = args.stream or cfg.get("stream_csv")
    if not stream_csv:
        raise RuntimeError("Missing stream_csv in config or --stream argument")

    tls_cfg = cfg.get("tls", {})
    ca_path = tls_cfg["ca"]
    cert_path = tls_cfg["cert"]
    key_path = tls_cfg["key"]

    print(f"[MQTT STREAM PUB] Connect {broker_host}:{broker_port} TLS, qos={qos}")
    client = mqtt.Client(client_id="mqtt-stream-publisher", protocol=mqtt.MQTTv311)

    client.tls_set(ca_certs=ca_path, certfile=cert_path, keyfile=key_path)
    client.connect(broker_host, broker_port, keepalive=60)
    client.loop_start()

    rows = []
    with open(stream_csv, "r", encoding="utf-8") as f:
        r = csv.DictReader(f)
        for row in r:
            rows.append(row)

    if not rows:
        raise RuntimeError(f"Stream file empty: {stream_csv}")

    print(f"[MQTT STREAM PUB] Loaded {len(rows)} rows from {stream_csv}")

    t0 = time.perf_counter()
    sent = 0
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

            payload = {
                # robust: some subscribers expect "ts", others "ts_src"
                "ts": ts_src,
                "ts_src": ts_src,
                "seq": seq,
                "t_rel_s": t_rel,
                "T": T,
                "RH": RH,
                "label_msg": label_msg,
            }

            client.publish(topic, json.dumps(payload), qos=qos)
            sent += 1

        print(f"[MQTT STREAM PUB] Done. sent={sent}")
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()

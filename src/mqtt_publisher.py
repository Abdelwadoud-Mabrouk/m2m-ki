# src/mqtt_publisher.py

import argparse
import json
import time

import yaml  # pip install pyyaml
import paho.mqtt.client as mqtt

from generator import EnvSignalGenerator, GeneratorConfig


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    parser = argparse.ArgumentParser(description="MQTT Publisher für T/RH (benign)")
    parser.add_argument(
        "--config",
        "-c",
        type=str,
        default="configs/mqtt_benign_001.yaml",
        help="Pfad zur YAML-Konfiguration",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)

    broker_host = cfg["broker_host"]
    broker_port = int(cfg.get("broker_port", 8883))
    topic = cfg["topic"]
    seed = int(cfg.get("seed", 12345))
    rate_hz = float(cfg.get("rate_hz", 10.0))
    duration_s = float(cfg.get("duration_s", 10.0))

    tls_cfg = cfg.get("tls", {})
    ca_path = tls_cfg["ca"]
    cert_path = tls_cfg["cert"]
    key_path = tls_cfg["key"]

    print(f"[PUBLISHER] Verbinde zu {broker_host}:{broker_port} (TLS)...")

    client = mqtt.Client(
        client_id="mqtt-env-publisher",
        protocol=mqtt.MQTTv311,
    )

    # TLS + Client-Zertifikat
    client.tls_set(
        ca_certs=ca_path,
        certfile=cert_path,
        keyfile=key_path,
    )

    client.connect(broker_host, broker_port, keepalive=60)
    client.loop_start()

    gen = EnvSignalGenerator(GeneratorConfig(seed=seed, rate_hz=rate_hz))

    end_time = time.time() + duration_s
    count = 0

    print(f"[PUBLISHER] Starte Run für {duration_s} s @ {rate_hz} Hz, Topic={topic}")

    period = 1.0 / rate_hz
    t0 = time.perf_counter()
    next_t = t0
    end_t = t0 + duration_s

    count = 0
    try:
        while time.perf_counter() < end_t:
            sample = gen.next_sample()
            label_msg = row["label_msg"]   # <-- aus CSV
            payload = {
            "seq": seq,
            "T": T,
            "RH": RH,
            "ts_src": ts_src,
            "label_msg": label_msg,      # <-- WICHTIG
            "run_id": run_id
            }

            client.publish(topic, json.dumps(payload), qos=1)
            count += 1

            next_t += period
            sleep_s = next_t - time.perf_counter()
            if sleep_s > 0:
                time.sleep(sleep_s)
    finally:
        print(f"[PUBLISHER] gesendet: {count} messages")
        client.loop_stop()
        client.disconnect()

if __name__ == "__main__":
    main()


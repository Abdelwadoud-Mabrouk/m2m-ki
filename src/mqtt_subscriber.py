import argparse
import csv
import json
import time
from pathlib import Path
from typing import Optional

import yaml
import paho.mqtt.client as mqtt


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def open_csv_writer(csv_path: str):
    p = Path(csv_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    f = open(p, "w", newline="", encoding="utf-8")
    w = csv.writer(f)
    w.writerow(["ts_src", "ts_recv", "iat_ms", "seq", "T", "RH", "protocol", "run_id", "label_msg"])
    return w, f, p


class MqttCsvLogger:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg

        self.protocol = cfg.get("protocol", "mqtt")
        self.run_id = cfg.get("run_id", "mqtt_run_001")

        self.topic = cfg["topic"]
        self.duration_s = float(cfg.get("duration_s", 60.0))
        self.idle_timeout_s = float(cfg.get("idle_timeout_s", 2.0))

        tls_cfg = cfg.get("tls", {})
        self.ca_path = tls_cfg["ca"]
        self.cert_path = tls_cfg["cert"]
        self.key_path = tls_cfg["key"]

        self.broker_host = cfg["broker_host"]
        self.broker_port = int(cfg.get("broker_port", 8883))

        self.log_path = cfg.get("log_path", f"logs_stream/{self.run_id}.csv")
        self.w, self.f, self.out_path = open_csv_writer(self.log_path)

        self.client: Optional[mqtt.Client] = None
        self.start_time: Optional[float] = None
        self.last_msg_time: Optional[float] = None

        self.last_recv: Optional[float] = None  # für iat_ms
        self.msg_count = 0

    def on_connect(self, client, userdata, flags, rc):
        print(f"[SUBSCRIBER] Verbunden mit RC={rc}, abonniere Topic: {self.topic}")
        client.subscribe(self.topic, qos=1)

    def on_message(self, client, userdata, msg):
        try:
            payload = json.loads(msg.payload.decode("utf-8"))

            ts_src = float(payload["ts_src"])
            seq = int(payload["seq"])
            T = float(payload["T"])
            RH = float(payload["RH"])

            label_msg = str(payload.get("label_msg", "unknown")).strip().lower()
            if not label_msg:
                label_msg = "unknown"

            ts_recv = time.time()
            iat_ms = 0.0 if self.last_recv is None else (ts_recv - self.last_recv) * 1000.0
            self.last_recv = ts_recv

            self.w.writerow([
                f"{ts_src:.6f}",
                f"{ts_recv:.6f}",
                f"{iat_ms:.3f}",
                seq,
                f"{T:.3f}",
                f"{RH:.3f}",
                self.protocol,
                self.run_id,
                label_msg,
            ])

            self.msg_count += 1
            self.last_msg_time = time.time()

        except Exception as e:
            print(f"[SUBSCRIBER] Fehler beim Verarbeiten der Nachricht: {e}")

    def run(self):
        print(f"[SUBSCRIBER] Verbinde zu {self.broker_host}:{self.broker_port} (TLS)...")

        self.client = mqtt.Client(client_id="mqtt-env-subscriber", protocol=mqtt.MQTTv311)
        self.client.tls_set(ca_certs=self.ca_path, certfile=self.cert_path, keyfile=self.key_path)

        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message

        self.client.connect(self.broker_host, self.broker_port, keepalive=60)
        self.client.loop_start()

        self.start_time = time.time()
        self.last_msg_time = None
        self.last_recv = None

        print(f"[SUBSCRIBER] Lausche auf {self.topic} (max {self.duration_s}s, idle_timeout={self.idle_timeout_s}s)")
        print(f"[SUBSCRIBER] CSV -> {self.out_path}")

        try:
            while True:
                now = time.time()

                if now - self.start_time > self.duration_s:
                    print("[SUBSCRIBER] Beende wegen maximaler Laufzeit.")
                    break

                if self.last_msg_time is not None and (now - self.last_msg_time) > self.idle_timeout_s:
                    print("[SUBSCRIBER] Beende wegen Inaktivität (idle timeout).")
                    break

                time.sleep(0.1)
        finally:
            self.client.loop_stop()
            self.client.disconnect()
            self.f.close()

        print(f"[SUBSCRIBER] Fertig. Empfangene Nachrichten: {self.msg_count}")
        print(f"[SUBSCRIBER] CSV: {self.out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="MQTT Subscriber -> CSV Logger")
    parser.add_argument("-c", "--config", required=True, help="Pfad zur YAML-Konfiguration")
    args = parser.parse_args()

    cfg = load_config(args.config)
    runner = MqttCsvLogger(cfg)
    runner.run()


if __name__ == "__main__":
    main()
# src/opcua_client.py

import argparse
import json
import time
from typing import Optional

import yaml

from opcua import Client, ua

from logger_utils import CsvRunLogger, RunMeta


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


class SubHandler:
    """
    Handler für DataChange-Events.

    Strategie:
    - Für Humidity-Node: nur den letzten RH-Wert cachen.
    - Für Temperatur-Node: wenn ein RH-Wert vorhanden ist, Sample loggen.
    """

    def __init__(self, logger: CsvRunLogger, temp_node, hum_node):
        self.logger = logger
        self.temp_node = temp_node
        self.hum_node = hum_node
        self.seq = 0
        self.last_msg_time: Optional[float] = None
        self.last_RH: Optional[float] = None

    def datachange_notification(self, node, val, data):
        try:
            nodeid = node.nodeid

            # 1) Humidity-Update: nur RH cachen
            if nodeid == self.hum_node.nodeid:
                try:
                    self.last_RH = float(val)
                except Exception as e:
                    print(f"[OPCUA CLIENT] Fehler beim Cachen von RH: {e!r}")
                return

            # 2) Temperatur-Update: nur loggen, wenn wir schon einen RH-Wert haben
            if nodeid == self.temp_node.nodeid:
                if self.last_RH is None:
                    # Noch keinen gültigen RH-Wert -> überspringen
                    return

                dv = data.monitored_item.Value
                ts_src_dt = dv.SourceTimestamp or dv.ServerTimestamp
                if ts_src_dt is not None:
                    ts_src = ts_src_dt.timestamp()
                else:
                    ts_src = time.time()

                T = float(val)
                RH = self.last_RH

                self.seq += 1
                self.last_msg_time = time.time()

                self.logger.log_sample(
                    ts_src=ts_src,
                    seq=self.seq,
                    T=T,
                    RH=RH,
                )

        except Exception as e:
            # Hier jetzt mit repr(e), damit wir wirklich sehen, was los ist,
            # falls nochmal etwas schiefgeht.
            print(f"[OPCUA CLIENT] Fehler in datachange_notification: {e!r}")



class OpcUaCsvLogger:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg

        protocol = cfg.get("protocol", "opcua")
        run_id = cfg.get("run_id", "opcua_benign_001")
        label_msg = cfg.get("label_msg", "benign")

        self.meta = RunMeta(
            run_id=run_id,
            protocol=protocol,
            label_msg=label_msg,
            logs_dir="logs",
        )
        self.logger = CsvRunLogger(self.meta)

        self.endpoint = cfg["endpoint"]
        self.duration_s = float(cfg.get("duration_s", 10.0))

        tls_cfg = cfg["tls"]
        self.ca_path = tls_cfg["ca"]
        self.cert_path = tls_cfg["cert"]
        self.key_path = tls_cfg["key"]

        nodes_cfg = cfg["nodes"]
        self.temp_nodeid_str = nodes_cfg["temperature"]
        self.hum_nodeid_str = nodes_cfg["humidity"]

        self.client: Optional[Client] = None
        self.handler: Optional[SubHandler] = None
        self.subscription = None

        self.start_time: Optional[float] = None
        self.idle_timeout_s = 2.0

    def parse_nodeid(self, s: str) -> ua.NodeId:
        # erwartet Format: "ns=2;s=Line1.Temperature"
        try:
            parts = s.split(";")
            ns_part = parts[0]  # ns=2
            id_part = parts[1]  # s=Line1.Temperature
            ns_idx = int(ns_part.split("=")[1])
            id_type, id_val = id_part.split("=")
            if id_type == "s":
                return ua.NodeId(id_val, ns_idx)
            else:
                raise ValueError(f"Unsupported NodeId type in {s}")
        except Exception as e:
            raise ValueError(f"Ungültiges NodeId-Format: {s}: {e}") from e

    def run(self):
        print(f"[OPCUA CLIENT] Verbinde zu {self.endpoint}...")

        self.client = Client(self.endpoint)

        
        
        # Security: Basic256Sha256, Sign&Encrypt, mit Client-Zertifikat
        self.client.set_security_string(
            f"Basic256Sha256,SignAndEncrypt,{self.cert_path},{self.key_path}"
        )

        # Vertrauenswürdige CA (optional: Truststore etc.)
        # In einfachem Lab-Setup reicht obiger Aufruf meist.

        self.client.application_uri = "urn:opcua-client-benign"

        self.client.connect()
        print("[OPCUA CLIENT] Verbunden.")

        try:
            temp_nodeid = self.parse_nodeid(self.temp_nodeid_str)
            hum_nodeid = self.parse_nodeid(self.hum_nodeid_str)

            temp_node = self.client.get_node(temp_nodeid)
            hum_node = self.client.get_node(hum_nodeid)

            self.handler = SubHandler(self.logger, temp_node, hum_node)

            sub = self.client.create_subscription(100, self.handler)
            self.subscription = sub

            # monitored items
            sub.subscribe_data_change(temp_node)
            sub.subscribe_data_change(hum_node)

            self.start_time = time.time()
            last_msg_time: Optional[float] = None

            print(f"[OPCUA CLIENT] Lausche auf T/RH (max {self.duration_s}s, idle_timeout={self.idle_timeout_s}s)")

            while True:
                now = time.time()

                # idle timeout: Handler aktualisiert last_msg_time
                if self.handler.last_msg_time is not None:
                    last_msg_time = self.handler.last_msg_time

                if last_msg_time is not None and (now - last_msg_time) > self.idle_timeout_s:
                    print("[OPCUA CLIENT] Beende wegen Inaktivität (idle timeout).")
                    break

                if now - self.start_time > self.duration_s:
                    print("[OPCUA CLIENT] Beende wegen maximaler Laufzeit.")
                    break

                time.sleep(0.1)

        finally:
            if self.subscription is not None:
                self.subscription.delete()
            if self.client is not None:
                self.client.disconnect()
            self.logger.close()

        print(f"[OPCUA CLIENT] Fertig. CSV: logs/{self.meta.run_id}.csv")


def main() -> None:
    parser = argparse.ArgumentParser(description="OPC UA Client -> CSV Logger")
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        default="configs/opcua_benign_001.yaml",
        help="Pfad zur OPC-UA YAML-Konfiguration",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)
    runner = OpcUaCsvLogger(cfg)
    runner.run()


if __name__ == "__main__":
    main()

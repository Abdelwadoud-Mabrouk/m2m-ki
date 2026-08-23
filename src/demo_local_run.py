# src/demo_local_run.py

import time
import argparse
import yaml  # pip install pyyaml

from generator import EnvSignalGenerator, GeneratorConfig
from logger_utils import CsvRunLogger, RunMeta


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline-Run: Generator -> CSV (ohne Netzwerk)")
    parser.add_argument(
        "--config",
        "-c",
        type=str,
        default="configs/mqtt_benign_offline_001.yaml",
        help="Pfad zur YAML-Konfiguration",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)

    protocol = cfg.get("protocol", "mqtt")
    run_id = cfg.get("run_id", "mqtt_benign_offline_001")
    seed = int(cfg.get("seed", 12345))
    rate_hz = float(cfg.get("rate_hz", 10.0))
    duration_s = float(cfg.get("duration_s", 5.0))
    label_msg = cfg.get("label_msg", "benign")

    print(f"Starte Offline-Run: run_id={run_id}, protocol={protocol}, "
          f"seed={seed}, rate_hz={rate_hz}, duration_s={duration_s}")

    gen = EnvSignalGenerator(GeneratorConfig(seed=seed, rate_hz=rate_hz))
    meta = RunMeta(run_id=run_id, protocol=protocol, label_msg=label_msg, logs_dir="logs")

    with CsvRunLogger(meta) as logger:
        end_time = time.time() + duration_s
        while time.time() < end_time:
            sample = gen.next_sample()
            logger.log_sample(
                ts_src=sample["ts_src"],
                seq=sample["seq"],
                T=sample["T"],
                RH=sample["RH"],
            )

    print(f"Fertig. CSV: logs/{run_id}.csv")


if __name__ == "__main__":
    main()

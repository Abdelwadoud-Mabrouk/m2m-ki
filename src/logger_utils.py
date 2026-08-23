# src/logger_utils.py

import csv
import os
import time
from dataclasses import dataclass
from typing import Optional, TextIO


CSV_HEADER = [
    "ts_src",
    "ts_recv",
    "iat_ms",
    "seq",
    "T",
    "RH",
    "protocol",
    "run_id",
    "label_msg",
]


@dataclass
class RunMeta:
    run_id: str
    protocol: str
    label_msg: str = "benign"
    logs_dir: str = "logs"


class CsvRunLogger:
    """
    Schreibt einen Run in eine CSV-Datei mit einheitlichem Format.
    Wird später von MQTT-Subscriber und OPC UA-Client wiederverwendet.
    """

    def __init__(self, meta: RunMeta) -> None:
        self.meta = meta
        os.makedirs(meta.logs_dir, exist_ok=True)

        self.filepath = os.path.join(meta.logs_dir, f"{meta.run_id}.csv")
        self._fh: Optional[TextIO] = open(self.filepath, "w", newline="", encoding="utf-8")
        self._writer = csv.writer(self._fh)

        # Header schreiben
        self._writer.writerow(CSV_HEADER)

        self._last_ts_recv: Optional[float] = None

    def log_sample(self, ts_src: float, seq: int, T: float, RH: float) -> None:
        """
        Nimmt ein Sample vom Generator/Subscriber entgegen und schreibt eine Zeile.
        """
        ts_recv = time.time()
        if self._last_ts_recv is None:
            iat_ms = 0.0
        else:
            iat_ms = (ts_recv - self._last_ts_recv) * 1000.0

        self._last_ts_recv = ts_recv

        row = [
            f"{ts_src:.6f}",      # ts_src
            f"{ts_recv:.6f}",     # ts_recv
            f"{iat_ms:.3f}",      # iat_ms
            int(seq),             # seq
            f"{T:.3f}",           # T
            f"{RH:.3f}",          # RH
            self.meta.protocol,   # protocol
            self.meta.run_id,     # run_id
            self.meta.label_msg,  # label_msg
        ]
        self._writer.writerow(row)

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    # Für "with CsvRunLogger(...) as logger:"
    def __enter__(self) -> "CsvRunLogger":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

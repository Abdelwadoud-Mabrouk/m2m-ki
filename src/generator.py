# src/generator.py
from __future__ import annotations

from dataclasses import dataclass
import time
import math
import numpy as np


@dataclass
class GeneratorConfig:
    seed: int = 12345
    rate_hz: float = 10.0

    # ============================================================
    # OK-Definition Produktionshalle (für benign)
    # ============================================================
    clip_T_min: float = 17.0
    clip_T_max: float = 30.0
    clip_RH_min: float = 30.0
    clip_RH_max: float = 60.0

    # ============================================================
    # "Normal"-Zielwerte (benign) + sichtbare, aber plausible Varianz
    # ============================================================
    # Mittelpunkt (typisch Halle / Arbeitsraum)
    mu_T: float = 23.0
    mu_RH: float = 46.0

    # Mean-Reversion (Ornstein–Uhlenbeck): verhindert Drift an Grenzen
    # kleiner kappa => mehr sichtbare Schwankungen, aber trotzdem stabil
    kappa: float = 0.70

    # Rauschen (sichtbarer als vorher, aber noch realistisch)
    sigma_T: float = 0.45
    sigma_RH: float = 1.4

    # ============================================================
    # Events: Tür öffnen / Maschine an (realistische Muster)
    # ============================================================
    enable_events: bool = True

    # In 10 Minuten willst du i.d.R. 1–3 Tür-Events sehen => z.B. 8/h
    door_rate_per_hour: float = 4.0
    door_dT: float = -0.6         # Temperatur fällt kurz
    door_dRH: float = +0.8        # RH steigt kurz
    door_tau_s: float = 60.0       

    # Maschine: seltener, längerer Effekt (Abwärme)
    # In 10 Minuten evtl. 0–1 Event => z.B. 3/h
    machine_rate_per_hour: float = 1.5
    machine_dT: float = +0.9
    machine_dRH: float = -1.2
    machine_tau_s: float = 900.0   # 15 min Abklingen


class EnvSignalGenerator:
    """
    Benign-Generator für Produktionshallen-Umgebung:
      - Werte bleiben im OK-Bereich (T 17..30, RH 30..60)
      - realistische Schwankungen (keine lineare Drift/Clipping-Sättigung)
      - Events: Tür öffnen, Maschine an
    """

    def __init__(self, cfg: GeneratorConfig):
        self.cfg = cfg
        self.rng = np.random.default_rng(cfg.seed)
        self.seq = 0

        # Start im Zentrum
        self.T = float(cfg.mu_T)
        self.RH = float(cfg.mu_RH)

        self.dt = 1.0 / max(float(cfg.rate_hz), 1e-9)

        # Event-Amplituden (klingen exponentiell ab)
        self._door_amp_T = 0.0
        self._door_amp_RH = 0.0
        self._machine_amp_T = 0.0
        self._machine_amp_RH = 0.0

    def reset(self) -> None:
        self.seq = 0
        self.T = float(self.cfg.mu_T)
        self.RH = float(self.cfg.mu_RH)
        self._door_amp_T = 0.0
        self._door_amp_RH = 0.0
        self._machine_amp_T = 0.0
        self._machine_amp_RH = 0.0

    def _ou_step(self, x: float, mu: float, kappa: float, sigma: float, dt: float) -> float:
        # mean-reverting random walk
        return x + kappa * (mu - x) * dt + sigma * math.sqrt(dt) * self.rng.standard_normal()

    def _maybe_trigger_events(self) -> None:
        if not self.cfg.enable_events:
            return

        # Poisson-Approx: p = rate_per_sec * dt
        door_p = (self.cfg.door_rate_per_hour / 3600.0) * self.dt
        if self.rng.random() < door_p:
            self._door_amp_T += float(self.cfg.door_dT)
            self._door_amp_RH += float(self.cfg.door_dRH)

        machine_p = (self.cfg.machine_rate_per_hour / 3600.0) * self.dt
        if self.rng.random() < machine_p:
            self._machine_amp_T += float(self.cfg.machine_dT)
            self._machine_amp_RH += float(self.cfg.machine_dRH)

    def _decay_events(self) -> None:
        # amp *= exp(-dt/tau)
        if self.cfg.door_tau_s > 0:
            f = math.exp(-self.dt / self.cfg.door_tau_s)
            self._door_amp_T *= f
            self._door_amp_RH *= f

        if self.cfg.machine_tau_s > 0:
            f = math.exp(-self.dt / self.cfg.machine_tau_s)
            self._machine_amp_T *= f
            self._machine_amp_RH *= f

    def next_sample(self) -> dict:
        self.seq += 1

        # Events: trigger + decay
        self._maybe_trigger_events()
        self._decay_events()

        # Baseline: OU um mu_T/mu_RH
        self.T = self._ou_step(self.T, self.cfg.mu_T, self.cfg.kappa, self.cfg.sigma_T, self.dt)
        self.RH = self._ou_step(self.RH, self.cfg.mu_RH, self.cfg.kappa, self.cfg.sigma_RH, self.dt)

        # Event-Effekte addieren
        self.T += (self._door_amp_T + self._machine_amp_T)
        self.RH += (self._door_amp_RH + self._machine_amp_RH)

        # OK-Grenzen (Definition)
        self.T = float(np.clip(self.T, self.cfg.clip_T_min, self.cfg.clip_T_max))
        self.RH = float(np.clip(self.RH, self.cfg.clip_RH_min, self.cfg.clip_RH_max))

        epsT = 0.05
        epsRH = 0.20

        if self.T <= self.cfg.clip_T_min:
            self.T = self.cfg.clip_T_min + float(self.rng.uniform(0, epsT))
        if self.T >= self.cfg.clip_T_max:
            self.T = self.cfg.clip_T_max - float(self.rng.uniform(0, epsT))

        if self.RH <= self.cfg.clip_RH_min:
            self.RH = self.cfg.clip_RH_min + float(self.rng.uniform(0, epsRH))
        if self.RH >= self.cfg.clip_RH_max:
            self.RH = self.cfg.clip_RH_max - float(self.rng.uniform(0, epsRH))



        return {
            "ts_src": time.time(),
            "seq": self.seq,
            "T": round(self.T, 2),
            "RH": round(self.RH, 2),
        }

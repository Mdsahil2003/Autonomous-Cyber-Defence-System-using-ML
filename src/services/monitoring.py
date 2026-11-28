from __future__ import annotations

from pathlib import Path
from threading import Event, Thread
from typing import Optional

import pandas as pd

from .prediction import PredictionService
from .store import DataStore, EventRecord, new_id


class DatasetReplayer:
    def __init__(self, data_path: Path, predictor: PredictionService, store: DataStore):
        self.data_path = data_path
        self.predictor = predictor
        self.store = store
        self._thread: Optional[Thread] = None
        self._stop_event = Event()

    def start(self, interval_seconds: float = 2.5) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = Thread(target=self._run, args=(interval_seconds,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread and self._thread.is_alive():
            self._stop_event.set()
            self._thread.join(timeout=1.0)

    def status(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self, interval_seconds: float) -> None:
        if not self.data_path.exists():
            return
        df = pd.read_csv(self.data_path)
        for _, row in df.iterrows():
            if self._stop_event.is_set():
                break
            payload = row.to_dict()
            try:
                result = self.predictor.predict(payload)
            except Exception:
                continue
            event = EventRecord(
                id=new_id(),
                timestamp=self.store._now(),
                attack_type=result.attack_type,
                severity=result.severity,
                confidence=result.confidence_pct,
                protocol=result.protocol,
                source_ip=None,
                destination_ip=None,
                status="Investigating",
                session_id=result.session_id,
            )
            self.store.add_event(event)
            self._stop_event.wait(interval_seconds)

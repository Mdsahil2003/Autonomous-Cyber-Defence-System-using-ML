from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Deque, Dict, List, Optional
import uuid


@dataclass
class EventRecord:
    id: str
    timestamp: str
    attack_type: str
    severity: str
    confidence: float
    protocol: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    status: str = "Investigating"
    session_id: Optional[str] = None
    bytes_total: Optional[float] = None


@dataclass
class IncidentRecord:
    id: str
    timestamp: str
    attack_type: str
    severity: str
    protocol: Optional[str]
    confidence: float
    action_taken: str
    status: str
    event_id: str


@dataclass
class AlertRecord:
    id: str
    timestamp: str
    message: str
    severity: str
    event_id: str
    dismissed: bool = False


@dataclass
class ActionRecord:
    id: str
    timestamp: str
    action: str
    status: str
    event_id: Optional[str] = None
    incident_id: Optional[str] = None


@dataclass
class DataStore:
    max_events: int = 500
    max_incidents: int = 200
    max_alerts: int = 200
    max_actions: int = 200
    _lock: Lock = field(default_factory=Lock, init=False)
    _events: Deque[EventRecord] = field(default_factory=deque, init=False)
    _incidents: Deque[IncidentRecord] = field(default_factory=deque, init=False)
    _alerts: Deque[AlertRecord] = field(default_factory=deque, init=False)
    _actions: Deque[ActionRecord] = field(default_factory=deque, init=False)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def add_event(self, event: EventRecord) -> None:
        with self._lock:
            self._events.appendleft(event)
            while len(self._events) > self.max_events:
                self._events.pop()

    def add_incident(self, incident: IncidentRecord) -> None:
        with self._lock:
            self._incidents.appendleft(incident)
            while len(self._incidents) > self.max_incidents:
                self._incidents.pop()

    def add_alert(self, alert: AlertRecord) -> None:
        with self._lock:
            self._alerts.appendleft(alert)
            while len(self._alerts) > self.max_alerts:
                self._alerts.pop()

    def add_action(self, action: ActionRecord) -> None:
        with self._lock:
            self._actions.appendleft(action)
            while len(self._actions) > self.max_actions:
                self._actions.pop()

    def list_events(self, limit: int) -> List[EventRecord]:
        with self._lock:
            return list(self._events)[:limit]

    def list_incidents(self, limit: int, offset: int = 0) -> List[IncidentRecord]:
        with self._lock:
            return list(self._incidents)[offset : offset + limit]

    def list_alerts(self, limit: int) -> List[AlertRecord]:
        with self._lock:
            return list(self._alerts)[:limit]

    def list_actions(self, limit: int) -> List[ActionRecord]:
        with self._lock:
            return list(self._actions)[:limit]

    def dismiss_alert(self, alert_id: str) -> bool:
        with self._lock:
            for alert in self._alerts:
                if alert.id == alert_id:
                    alert.dismissed = True
                    return True
        return False

    def find_incident(self, incident_id: str) -> Optional[IncidentRecord]:
        with self._lock:
            for incident in self._incidents:
                if incident.id == incident_id:
                    return incident
        return None

    def find_event(self, event_id: str) -> Optional[EventRecord]:
        with self._lock:
            for event in self._events:
                if event.id == event_id:
                    return event
        return None

    def update_event_status(self, event_id: str, status: str) -> bool:
        with self._lock:
            for event in self._events:
                if event.id == event_id:
                    event.status = status
                    return True
        return False

    def summary(self) -> Dict[str, int]:
        with self._lock:
            total_events = len(self._events)
            total_threats = sum(
                1
                for event in self._events
                if (event.attack_type or "").strip().lower() not in {"normal", "normal traffic"}
            )
            critical_alerts = sum(1 for alert in self._alerts if not alert.dismissed)
            active_incidents = sum(1 for incident in self._incidents if incident.status != "Resolved")
            bytes_monitored = sum(event.bytes_total or 0 for event in self._events)
            active_connections = len({event.session_id for event in self._events if event.session_id})
        return {
            "total_events": total_events,
            "total_threats": total_threats,
            "critical_alerts": critical_alerts,
            "active_incidents": active_incidents,
            "bytes_monitored": bytes_monitored,
            "active_connections": active_connections,
        }


def new_id() -> str:
    return str(uuid.uuid4())

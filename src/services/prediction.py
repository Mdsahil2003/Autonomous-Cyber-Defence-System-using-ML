from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import uuid

import joblib
import pandas as pd


ATTACK_LABEL_MAP = {
    "normal": ("normal", "Safe"),
    "dos": ("DoS", "Critical"),
    "probe": ("Probe", "Medium"),
    "r2l": ("R2L", "High"),
    "u2r": ("U2R", "High"),
}

RESPONSE_MAP = {
    "Safe": "No action required. Continue monitoring.",
    "Medium": "Throttle suspicious hosts and flag session for review.",
    "High": "Isolate affected host and enforce privilege review.",
    "Critical": "Block suspicious IP and quarantine session immediately.",
}

EXPLANATION_MAP = {
    "Safe": "Traffic patterns align with baseline behavior.",
    "Medium": "Indicators suggest suspicious reconnaissance activity.",
    "High": "Signals indicate privilege misuse or credential abuse.",
    "Critical": "Detected anomalous TCP flags and packet bursts consistent with DDoS.",
}


@dataclass
class PredictionResult:
    prediction: int
    label: str
    attack_type: str
    severity: str
    confidence: float
    confidence_pct: float
    recommended_action: str
    explanation: str
    protocol: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    session_id: str
    bytes_total: Optional[float]
    categorical_decoded: Dict[str, Optional[str]]
    input_warnings: List[str]


class PredictionService:
    def __init__(self, model_path: Path, label_mapping_path: Path, feature_mapping_path: Path):
        self.model = joblib.load(model_path)
        self.feature_columns = list(self.model.feature_names_in_)
        self.label_mapping = self._load_mapping(label_mapping_path)
        self.feature_mapping = self._load_mapping(feature_mapping_path)

    @staticmethod
    def _load_mapping(path: Path) -> Dict[str, List[str]] | List[str] | None:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None

    def _decode_feature(self, feature: str, value: Optional[float]) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(self.feature_mapping, dict):
            return None
        mapping = self.feature_mapping.get(feature)
        if not mapping:
            return None
        index = int(value)
        if 0 <= index < len(mapping):
            return str(mapping[index])
        return None

    def _encode_feature(self, feature: str, value) -> Optional[float]:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            stripped = value.strip()
            if stripped == "":
                return None
            try:
                return float(stripped)
            except ValueError:
                pass
            if isinstance(self.feature_mapping, dict):
                mapping = self.feature_mapping.get(feature)
                if mapping:
                    if stripped in mapping:
                        return float(mapping.index(stripped))
                    lowered = stripped.lower()
                    for idx, item in enumerate(mapping):
                        if isinstance(item, str) and item.lower() == lowered:
                            return float(idx)
            raise ValueError(f"Unsupported categorical value for {feature}: {value}")
        return value

    def _decode_label(self, predicted_value: int) -> str:
        if isinstance(self.label_mapping, list) and self.label_mapping:
            if 0 <= predicted_value < len(self.label_mapping):
                return str(self.label_mapping[predicted_value])
        return str(predicted_value)

    def _classify(self, label: str) -> Tuple[str, str]:
        key = label.lower()
        attack_type, severity = ATTACK_LABEL_MAP.get(key, (label, "High"))
        return attack_type, severity

    def predict(self, payload: dict) -> PredictionResult:
        if payload is None:
            raise ValueError("Request body must contain JSON data.")

        missing_columns = [column for column in self.feature_columns if column not in payload]
        if missing_columns:
            raise ValueError(f"Missing required feature columns: {missing_columns}")

        normalized_payload = {
            column: self._encode_feature(column, payload.get(column))
            for column in self.feature_columns
        }

        input_df = pd.DataFrame([normalized_payload])

        input_df = input_df[self.feature_columns]
        input_df = input_df.apply(pd.to_numeric, errors="coerce")
        if input_df.isna().any().any():
            raise ValueError("All feature values must be numeric.")

        prediction = int(self.model.predict(input_df)[0])
        if hasattr(self.model, "predict_proba"):
            confidence = float(self.model.predict_proba(input_df).max(axis=1)[0])
        else:
            confidence = 1.0
        label = self._decode_label(prediction)
        attack_type, severity = self._classify(label)
        confidence_pct = round(confidence * 100, 1)
        protocol = self._decode_feature("protocol_type", normalized_payload.get("protocol_type"))
        service = self._decode_feature("service", normalized_payload.get("service"))
        flag = self._decode_feature("flag", normalized_payload.get("flag"))
        decoded_fields = {
            "protocol_type": protocol,
            "service": service,
            "flag": flag,
        }
        warnings: List[str] = []
        for feature, decoded in decoded_fields.items():
            raw_value = payload.get(feature)
            if raw_value is None:
                continue
            numeric_like = False
            if isinstance(raw_value, (int, float)):
                numeric_like = True
            elif isinstance(raw_value, str):
                numeric_like = raw_value.strip().isdigit()
            if numeric_like and decoded:
                warnings.append(f"{feature}={raw_value} maps to {decoded}")
            if numeric_like and decoded is None:
                warnings.append(f"{feature}={raw_value} has no mapping")
        source_ip = payload.get("source_ip")
        destination_ip = payload.get("destination_ip")
        session_id = payload.get("session_id") or str(uuid.uuid4())
        bytes_total = None
        try:
            bytes_total = float(normalized_payload.get("src_bytes", 0)) + float(
                normalized_payload.get("dst_bytes", 0)
            )
        except (TypeError, ValueError):
            bytes_total = None

        return PredictionResult(
            prediction=prediction,
            label=label,
            attack_type=attack_type,
            severity=severity,
            confidence=confidence,
            confidence_pct=confidence_pct,
            recommended_action=RESPONSE_MAP.get(severity, "Review in analyst queue."),
            explanation=EXPLANATION_MAP.get(severity, "Analysis pending."),
            protocol=protocol,
            source_ip=source_ip,
            destination_ip=destination_ip,
            session_id=session_id,
            bytes_total=bytes_total,
            categorical_decoded=decoded_fields,
            input_warnings=warnings,
        )

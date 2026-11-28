from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = PROJECT_ROOT / "data" / "KDDTrain+Multi.csv"
TARGET_CANDIDATES = ["class", "xAttack", "label"]


def resolve_target_column(frame: pd.DataFrame) -> str:
    target_column = next((col for col in TARGET_CANDIDATES if col in frame.columns), None)
    if target_column is None:
        raise ValueError(
            f"Expected one of {TARGET_CANDIDATES} as the target column in {DATA_PATH}."
        )
    return target_column


def build_payload(row_index: int) -> dict:
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Preprocessed data not found at {DATA_PATH}. Run src/preprocess.py first."
        )

    df = pd.read_csv(DATA_PATH)
    target_column = resolve_target_column(df)
    features = df.drop(columns=[target_column])

    if row_index < 0 or row_index >= len(features):
        raise IndexError(
            f"Row index {row_index} is out of range for dataset length {len(features)}."
        )

    return features.iloc[row_index].to_dict()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a valid API payload JSON.")
    parser.add_argument(
        "--row",
        type=int,
        default=0,
        help="Row index from the preprocessed dataset to export.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional path to write the JSON payload.",
    )
    args = parser.parse_args()

    payload = build_payload(args.row)
    payload_json = json.dumps(payload, indent=2)

    if args.out:
        args.out.write_text(payload_json, encoding="utf-8")
        print(f"Payload written to {args.out}")
    else:
        print(payload_json)


if __name__ == "__main__":
    main()

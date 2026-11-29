"""Low-confidence evidence for the offline three-feature CIC flow track."""
from soc_multi_dataset import SHARED

UNITS = {"duration_seconds": "seconds", "forward_packets": "packets", "reverse_packets": "packets"}
MESSAGE = "Low confidence: input outside observed model training range"


def training_bounds(fit):
    return fit[list(SHARED)].agg(["min", "max"])


def outside_training(frame, bounds):
    values = frame[list(SHARED)]
    return values.lt(bounds.loc["min"]) | values.gt(bounds.loc["max"])


def range_summary(frame, bounds, outside):
    examples = {}
    counts = {}
    for feature in SHARED:
        flagged = outside[feature]
        counts[feature] = int(flagged.sum())
        if flagged.any():
            examples[feature] = {
                "value": float(frame.loc[flagged, feature].iloc[0]),
                "unit": UNITS[feature],
                "training_min": float(bounds.at["min", feature]),
                "training_max": float(bounds.at["max", feature]),
            }
    return {
        "observations": len(frame),
        "advisory_observations": int(outside.any(axis=1).sum()),
        "outside_by_feature": counts,
        "example_outside_values": examples,
    }


def advisory_overlap(advisory, attack_alert):
    return {
        "same_observation_as_attack_alert": int((advisory & attack_alert).sum()),
        "advisory_without_attack_alert": int((advisory & ~attack_alert).sum()),
    }

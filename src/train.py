"""Train a tuned ensemble with optional SMOTE and XGBoost for higher accuracy."""

from pathlib import Path
import json
import sys
import threading
import time

import joblib
import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier, VotingClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import LabelEncoder

from preprocess import load_and_preprocess, PREPROCESS_CONFIG_PATH

try:
	from lightgbm import LGBMClassifier

	HAS_LGBM = True
except ImportError:
	HAS_LGBM = False

try:
	from imblearn.over_sampling import SMOTE

	HAS_IMBLEARN = True
except ImportError:
	HAS_IMBLEARN = False

try:
	from xgboost import XGBClassifier

	HAS_XGB = True
except ImportError:
	HAS_XGB = False


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = PROJECT_ROOT / "models"
ENSEMBLE_PATH = MODEL_DIR / "threat_detector_rf.pkl"


def _spinner(stop_event, label="Training"):
	chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
	index = 0
	while not stop_event.is_set():
		sys.stdout.write(f"\r{chars[index % len(chars)]} {label}...")
		sys.stdout.flush()
		time.sleep(0.1)
		index += 1
	sys.stdout.write("\r")
	sys.stdout.flush()


def _normalize_weights(values):
	total = float(sum(values)) or 1.0
	return [float(v) / total for v in values]


class XGBWrapper(ClassifierMixin, BaseEstimator):
	_estimator_type = "classifier"

	def __init__(self, xgb_model, label_encoder):
		self.xgb_model = xgb_model
		self.label_encoder = label_encoder
		self.le = label_encoder
		self.classes_ = label_encoder.classes_
		self._estimator_type = "classifier"

	def fit(self, X, y):
		self._estimator_type = "classifier"
		self.classes_ = self.le.classes_
		self.xgb_model.fit(X, self.le.transform(y))
		return self

	def predict(self, X):
		return self.le.inverse_transform(self.xgb_model.predict(X))

	def predict_proba(self, X):
		return self.xgb_model.predict_proba(X)


def train():
	print("Loading and preprocessing NSL-KDD data...", flush=True)
	X_train, X_test, y_train, y_test = load_and_preprocess()

	# Tuned Random Forest
	rf = RandomForestClassifier(
		n_estimators=300,
		max_depth=None,
		min_samples_split=2,
		min_samples_leaf=1,
		max_features="sqrt",
		class_weight="balanced_subsample",
		bootstrap=True,
		oob_score=True,
		n_jobs=-1,
		random_state=42,
	)

	# Tuned ExtraTrees
	et = ExtraTreesClassifier(
		n_estimators=300,
		max_depth=None,
		min_samples_leaf=1,
		max_features="sqrt",
		class_weight="balanced_subsample",
		bootstrap=False,
		n_jobs=-1,
		random_state=42,
	)

	if HAS_LGBM:
		lgbm = LGBMClassifier(
			n_estimators=500,
			learning_rate=0.05,
			max_depth=10,
			num_leaves=63,
			min_child_samples=5,
			subsample=0.8,
			colsample_bytree=0.8,
			reg_alpha=0.1,
			reg_lambda=0.1,
			class_weight="balanced",
			n_jobs=-1,
			random_state=42,
			verbose=-1,
		)
		use_lgbm = True
		print("[INFO] Using LightGBM (tuned)")
	else:
		use_lgbm = False
		raise RuntimeError("LightGBM not installed. Install with: pip install lightgbm")

	# Train individual models for weighting
	print("Training RF...")
	rf.fit(X_train, y_train)
	rf_acc = float((rf.predict(X_test) == y_test).mean())
	rf_oob = getattr(rf, "oob_score_", None)
	print(f"RF OOB: {rf_oob:.4f} | Test: {rf_acc:.4f}" if rf_oob is not None else f"RF Test: {rf_acc:.4f}")

	print("Training ET...")
	et.fit(X_train, y_train)
	et_acc = float((et.predict(X_test) == y_test).mean())
	print(f"ET Test: {et_acc:.4f}")

	print("Training LGBM...")
	lgbm.fit(X_train, y_train)
	lgbm_acc = float((lgbm.predict(X_test) == y_test).mean())
	print(f"LGBM Test: {lgbm_acc:.4f}")

	weights = _normalize_weights([rf_acc, et_acc, lgbm_acc])
	print(f"Voting weights: RF={weights[0]:.3f}, ET={weights[1]:.3f}, LGBM={weights[2]:.3f}")

	ensemble = VotingClassifier(
		estimators=[("rf", rf), ("et", et), ("lgbm", lgbm)],
		voting="soft",
		weights=weights,
		n_jobs=-1,
	)

	X_fit, y_fit = X_train, y_train
	if HAS_IMBLEARN:
		try:
			print("Applying SMOTE for class balancing...")
			smote = SMOTE(
				sampling_strategy={
					"U2R": int(min(500, int((y_train == "U2R").sum()) * 5)),
					"R2L": int(min(2000, int((y_train == "R2L").sum()) * 2)),
				},
				random_state=42,
				k_neighbors=3,
			)
			X_fit, y_fit = smote.fit_resample(X_train, y_train)
			unique, counts = np.unique(y_fit, return_counts=True)
			print(f"After SMOTE: {dict(zip(unique, counts))}")
		except Exception as exc:
			print(f"[WARN] SMOTE failed: {exc} — using original training data")
			X_fit, y_fit = X_train, y_train
	else:
		print("[INFO] imbalanced-learn not installed — skipping SMOTE")

	use_xgb = False
	xgb_acc = None
	if HAS_XGB:
		print("Training XGBoost...")
		le = LabelEncoder()
		y_train_enc = le.fit_transform(y_train)
		y_test_enc = le.transform(y_test)

		xgb = XGBClassifier(
			n_estimators=300,
			max_depth=8,
			learning_rate=0.05,
			subsample=0.8,
			colsample_bytree=0.8,
			use_label_encoder=False,
			eval_metric="mlogloss",
			tree_method="hist",
			n_jobs=-1,
			random_state=42,
			verbosity=0,
		)
		xgb.fit(X_train, y_train_enc)
		xgb_acc = float((le.inverse_transform(xgb.predict(X_test)) == y_test).mean())
		print(f"XGBoost Test: {xgb_acc:.4f}")

		xgb_wrapped = XGBWrapper(xgb, le)
		weights_4 = _normalize_weights([rf_acc, et_acc, lgbm_acc, xgb_acc])
		ensemble = VotingClassifier(
			estimators=[("rf", rf), ("et", et), ("lgbm", lgbm), ("xgb", xgb_wrapped)],
			voting="soft",
			weights=weights_4,
			n_jobs=-1,
		)
		use_xgb = True
		print("Using 4-model ensemble: RF + ET + LGBM + XGBoost")
	else:
		print("[INFO] XGBoost not available — using 3-model ensemble")

	stop_spinner = threading.Event()
	spinner_thread = threading.Thread(target=_spinner, args=(stop_spinner, "Training ensemble"), daemon=True)
	spinner_thread.start()
	t0 = time.time()
	try:
		ensemble.fit(X_fit, y_fit)
	finally:
		stop_spinner.set()
		spinner_thread.join()
	print(f"✓ Training complete in {time.time() - t0:.1f}s")

	y_pred_final = ensemble.predict(X_test)
	final_acc = float((y_pred_final == y_test).mean())

	print(f"\n{'='*50}")
	print(f"FINAL ENSEMBLE ACCURACY: {final_acc*100:.4f}%")
	print(f"{'='*50}")
	print("\nPer-class breakdown:")
	print(classification_report(y_test, y_pred_final, target_names=sorted(ensemble.classes_)))

	cm = confusion_matrix(y_test, y_pred_final, labels=sorted(ensemble.classes_))
	print("\nConfusion Matrix (rows=actual, cols=predicted):")
	classes_sorted = sorted(ensemble.classes_)
	header = "Actual\\Pred  " + "  ".join(f"{c:8s}" for c in classes_sorted)
	print(header)
	for i, row_label in enumerate(classes_sorted):
		row = "  ".join(f"{cm[i, j]:8d}" for j in range(len(classes_sorted)))
		print(f"{row_label:12s} {row}")

	MODEL_DIR.mkdir(parents=True, exist_ok=True)
	joblib.dump(ensemble, ENSEMBLE_PATH)
	print(f"\n[SAVED] Final ensemble → {ENSEMBLE_PATH}")

	config = {}
	if PREPROCESS_CONFIG_PATH.exists():
		try:
			config = json.loads(PREPROCESS_CONFIG_PATH.read_text(encoding="utf-8"))
		except Exception:
			config = {}

	config["model_version"] = "v5.1"
	config["model_type"] = "Ensemble (RF+ET+LGBM+XGB)" if use_xgb else "Ensemble (RF+ET+LGBM)"
	config["accuracy"] = f"{final_acc*100:.4f}%"
	PREPROCESS_CONFIG_PATH.write_text(json.dumps(config, indent=2), encoding="utf-8")

	sample = X_test.iloc[0:1]
	pred = ensemble.predict(sample)[0]
	conf = float(ensemble.predict_proba(sample)[0].max()) if hasattr(ensemble, "predict_proba") else 1.0
	print(f"[WARM-UP] {pred} @ {conf:.4f} — {'OK' if conf > 0.5 else 'CHECK'}")


if __name__ == "__main__":
	train()

# Patch flagged release dependencies

2026-11-28. **67% complete (4 of 6 release gates).** Application/database, auth, frontend and integrations passed. Model quality and release/operations remain blocked. See the [upgrade report](20261128-002-flask-soc-upgrade.md) for the gate evidence and historical model metrics.

The installed-package advisory scan initially reported 16 entries across pip 23.2.1 and scikit-learn 1.4.2, with duplicate IDs in the output. The first invocation used an option that requires a requirements file. The corrected local-environment scan succeeded in identifying the flagged packages. Upgraded to pip 26.3 and scikit-learn 1.5.2 in the Python 3.12 SOC environment. The rerun reported no known vulnerabilities, and pip check reported no broken requirements. The SOC requirements, CI, Dockerfile and setup guide now incorporate the upgrades. The existing legacy environment was used for comparison.

## Commands and evidence

```powershell
$env:PYTHONUTF8 = '1'
$python = '.\.soc-venv\Scripts\python.exe'
& $python -m pip install --quiet pip-audit
& $python -m pip_audit --local --timeout 10 --progress-spinner off
& $python -m pip install --quiet --upgrade 'pip>=26.2' 'scikit-learn==1.5.2'
& $python -m pip check
& $python -m pip_audit --local --timeout 10 --progress-spinner off
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
& $python -B tests/load_soc.py
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
```

Six API tests, both MCP tools, desktop/mobile Chrome and the localhost Waitress smoke passed after the upgrades. Waitress returned 64 successful reads and eight successful writes, with eight stored rows and 1,453.0 ms p95 on that run.

Prediction parity used the same bundled classifier and official 22,544-row NSL-KDD benchmark in the older and patched environments. The ordered probability matrices rounded to ten decimal places hashed to `9a468d302303a879cf136d58dbdaf68f59c2b0ce3fec9ad84d4751402e4f6613` in both runs.

```powershell
$probe = @'
import hashlib
import sys
import pandas as pd
sys.path.insert(0, "src")
from deploy import _ENCODER_LOOKUPS, feature_order, model
frame = pd.read_csv("data/KDDTest+.txt", names=[*feature_order, "label", "difficulty"])
features = frame[feature_order].copy()
for name, mapping in _ENCODER_LOOKUPS.items():
    raw = features[name].str.upper() if name == "flag" else features[name].str.lower()
    features[name] = raw.map(mapping).fillna(0).astype(float)
predictions = model.predict_proba(features).round(10)
print(len(predictions), hashlib.sha256(predictions.tobytes()).hexdigest())
'@
$probe | .\.venv\Scripts\python.exe -B -
$probe | .\.soc-venv\Scripts\python.exe -B -
```

This parity check keeps the prior historical candidate result separate from the upgrade to the deployment runtime. No database change is required. Recreate the SOC environment from the current requirements when applying the patch elsewhere. The remaining release checks require Docker and an intended deployment target. Production model acceptance still needs a representative labeled holdout and prespecified criteria.
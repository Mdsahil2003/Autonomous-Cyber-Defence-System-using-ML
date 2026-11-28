# Sentinel SOC progress

2026-11-28. **67% complete (4 of 6 release gates passed, rounded).** The existing Flask workspace now includes a Sentinel SOC analyst app at localhost port 5001, durable SQLite telemetry and reviews, session and token access, a responsive dashboard, and two read-only MCP tools.

Application/database, auth, frontend, and integration gates passed locally. The six API tests, both live MCP tools, Chrome desktop/mobile workflows, and a short Waitress load smoke passed. Docker and target deployment verification remain blocked.

The offline historical candidate scored **73.86% accuracy** and **47.24% macro F1**. R2L recall was **0.24%** and U2R recall was **0.28%**. Production alerting remains pending a fresh representative holdout and pre-agreed criteria.

The dependency advisory scan passed after patching pip and scikit-learn and verifying bundled model score parity on all 22,544 historical rows.

Clean Windows restart, online backup and restore, invalid configuration, missing-model degradation and recovery passed. Docker and authorized staging are still needed to verify deployment.

The offline threshold candidate improved development-check R2L recall to 198/199 and U2R recall to 10/10, with 33 false alerts among 13,467 normal rows. The bundled model remains active. The production gate needs a sealed representative holdout and approved limits.

The offline candidate and evaluator are frozen. Paired synthetic scoring verified both models, 95% intervals and leakage controls. Model acceptance needs approved limits and an untouched operational holdout. Local recovery passed again, with container and staging verification pending access.

Versioned network, authentication and web telemetry passed phase-one ingest, replay, incident and review checks. Five families reproduced with synthetic fixtures.

[Network, authentication and web phase](updates/20261128-006-network-auth-web.md)  
[Freeze, proposed acceptance, and staging readiness](updates/20261128-005-freeze-and-acceptance-prep.md)  
[Local recovery and rare-class model review](updates/20261128-004-model-review-and-recovery.md)  
[Dependency audit, fixes, and verification](updates/20261128-003-dependency-audit-fixes.md)  
[Upgrade, verification commands, and gate evidence](updates/20261128-002-flask-soc-upgrade.md)  
[Prior baseline and local repair](updates/20261128-001-baseline-and-local-repair.md)  
[Setup and operations](../docs/SENTINEL.md)
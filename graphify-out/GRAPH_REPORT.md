# CloudShield IQ — Graphify Knowledge Graph Report

- **Generated:** `2026-12-10T22:27:48.451273+00:00`
- **Nodes:** `782`
- **Edges:** `1111` (`EXTRACTED`: 1111, `INFERRED`: 0)
- **Communities:** `108`

## Node Breakdown
| Kind | Count |
| --- | ---: |
| `function` | 446 |
| `class` | 160 |
| `file` | 87 |
| `endpoint` | 34 |
| `test_file` | 31 |
| `dataset` | 17 |
| `config` | 6 |
| `component` | 1 |

## Edge Breakdown
| Relation | Count |
| --- | ---: |
| `defines` | 641 |
| `imports` | 236 |
| `calls` | 162 |
| `tests` | 72 |

## God Nodes (Architectural Hubs)
| Node | Kind | File | Degree | In | Out | Betweenness |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `taxonomy.py` | `file` | `backend/app/core/taxonomy.py` | 45 | 39 | 6 | 0.171688 |
| `events.py` | `file` | `backend/app/schemas/events.py` | 43 | 38 | 5 | 0.246 |
| `client.ts` | `file` | `frontend/src/api/client.ts` | 33 | 0 | 33 | 0.002049 |
| `test_repositories.py` | `test_file` | `tests/integration/test_repositories.py` | 28 | 0 | 28 | 0.082847 |
| `ml.py` | `file` | `backend/app/api/v1/endpoints/ml.py` | 28 | 0 | 28 | 0.058635 |
| `main.py` | `file` | `backend/app/main.py` | 26 | 20 | 6 | 0.146219 |
| `catalog.py` | `file` | `backend/app/compliance/controls/catalog.py` | 25 | 4 | 21 | 0.073873 |
| `recommendations.py` | `file` | `backend/app/schemas/recommendations.py` | 25 | 11 | 14 | 0.032981 |
| `logging.py` | `file` | `backend/app/core/logging.py` | 20 | 15 | 5 | 0.110035 |
| `assessments.py` | `file` | `backend/app/schemas/assessments.py` | 20 | 15 | 5 | 0.035862 |
| `compliance.py` | `file` | `backend/app/schemas/compliance.py` | 19 | 14 | 5 | 0.026077 |
| `make_mock_session` | `function` | `tests/integration/test_repositories.py` | 19 | 19 | 0 | 0.019656 |
| `catalog.py` | `file` | `backend/app/ml/rules/catalog.py` | 17 | 6 | 11 | 0.033209 |
| `risk_engine.py` | `file` | `backend/app/services/ml/risk_engine.py` | 16 | 7 | 9 | 0.08343 |
| `database.py` | `file` | `backend/app/core/database.py` | 16 | 8 | 8 | 0.041062 |

## Top Functional Communities
| Community | Subsystem | Size | Key Nodes |
| --- | --- | ---: | --- |
| `comm_0` | `backend/app` | 90 | `events.py`, `main.py`, `logging.py`, `ingestion.py` |
| `comm_1` | `frontend/src` | 37 | `client.ts`, `config.ts`, `HealthData`, `IngestionResult` |
| `comm_2` | `backend/app` | 35 | `catalog.py`, `CisAwsRootAccountControl`, `CisAwsMfaConsoleControl`, `CisAwsS3PublicReadControl` |
| `comm_3` | `backend/app` | 29 | `taxonomy.py`, `assessments.py`, `test_engine.py`, `recommendations.py` |
| `comm_4` | `tests/integration` | 25 | `test_repositories.py`, `make_mock_session`, `TestBaseRepository`, `TestEventRepository` |
| `comm_5` | `backend/app` | 24 | `ml.py`, `POST /explain/batch`, `POST /detect`, `POST /classify-risk` |
| `comm_6` | `backend/app` | 24 | `tree_shap.py`, `TreeSHAPExplainer`, `test_tree_shap.py`, `explain_event` |
| `comm_7` | `backend/app` | 24 | `risk_classifier.py`, `test_risk_classifier.py`, `SupervisedRiskClassifier`, `SupervisedRiskMetadata` |
| `comm_8` | `tests/unit` | 21 | `TestIngestionAPIEndpoints`, `TestNormalizerExtensions`, `TestIngestionPipeline`, `test_normalize_azure_activity_log` |
| `comm_9` | `tests/unit` | 21 | `test_schemas.py`, `TestCanonicalTaxonomy`, `TestEventSchemas`, `TestAssessmentSchemas` |
| `comm_10` | `tests/unit` | 21 | `_create_test_event`, `test_rule_engine.py`, `TestIndividualRules`, `TestRuleBasedRiskEngine` |
| `comm_11` | `tests/unit` | 20 | `test_controls.py`, `make_sample_event`, `TestCisAwsControls`, `TestCisAzureControls` |
| `comm_12` | `backend/app` | 16 | `findings.py`, `explanation.py`, `service.py`, `sanitizer.py` |
| `comm_13` | `backend/app` | 16 | `catalog.py`, `get_default_rules`, `RootActivityRule`, `PrivilegeEscalationNoMfaRule` |
| `comm_14` | `tests/unit` | 16 | `test_llm_explanation.py`, `TestExplanationApiEndpoints`, `TestEvidenceSanitizer`, `TestGroundedExplanationService` |
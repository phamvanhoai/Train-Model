from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import fbeta_score, make_scorer
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold

from train_temporal_candidate import (
    ROBUST_CATEGORICAL,
    ROBUST_NUMERIC,
    candidate_search_space,
    decision_scores,
    metrics,
    select_escalation_threshold,
    select_threshold,
)
from securaai_ml.temporal import (
    OPERATIONAL_GATES,
    add_session_temporal_features,
    operational_gate,
)
from securaai_ml.windows_apt_temporal import load_windows_apt_temporal


ROOT = Path(__file__).resolve().parents[1]
CONTROLLED_INPUTS = (
    ("SYNTHETIC_SCENARIO", ROOT / "data/securaai_scenarios/securaai_scenarios.csv"),
    ("CONTROLLED_REAL_WINDOWS_LAB", ROOT / "data/real_windows_auth_lab/real_windows_auth_v1.csv"),
    ("CONTROLLED_MULTIWINDOW_SCENARIO", ROOT / "data/securaai_scenarios/securaai_multiwindow_scenarios.csv"),
)
WINDOWS_APT_DIR = ROOT / "data/raw"
V8_METADATA = ROOT / "artifacts-temporal-1m5m15m60m-candidate/model_metadata.json"
OUTPUT = ROOT / "artifacts-temporal-open-v9"
MODEL_VERSION = "securaai-temporal-open-windows-apt-candidate-v9"


def _controlled_data() -> tuple[pd.DataFrame, pd.DataFrame]:
    raw_parts = []
    feature_parts = []
    for origin, path in CONTROLLED_INPUTS:
        source = pd.read_csv(path, dtype=str).fillna("")
        source["dataset_origin"] = origin
        source["scenario_id"] = origin.lower() + "|" + source["scenario_id"].astype(str)
        raw_parts.append(source)
        feature_parts.append(add_session_temporal_features(source))
    return (
        pd.concat(raw_parts, ignore_index=True, sort=False).fillna(""),
        pd.concat(feature_parts, ignore_index=True, sort=False).fillna(0),
    )


def _score(model, frame: pd.DataFrame) -> np.ndarray:
    score = decision_scores(model, frame)
    return np.where(operational_gate(frame), score, 0.0)


def _origin_metrics(
    raw: pd.DataFrame,
    target: pd.Series,
    features: pd.DataFrame,
    mask: pd.Series,
    model,
    threshold: float,
) -> dict[str, dict[str, object]]:
    output = {}
    for origin in sorted(raw.loc[mask, "dataset_origin"].unique()):
        origin_mask = mask & raw["dataset_origin"].eq(origin)
        score = _score(model, features.loc[origin_mask])
        output[origin] = {
            "rows": int(origin_mask.sum()),
            **metrics(target.loc[origin_mask], score >= threshold),
        }
    return output


def _controlled_open_metrics(
    raw: pd.DataFrame,
    target: pd.Series,
    features: pd.DataFrame,
    mask: pd.Series,
    model,
    threshold: float,
) -> dict[str, dict[str, object]]:
    result = {}
    for name, source_mask in {
        "controlled": ~raw["dataset_origin"].eq("WINDOWS_APT_2025_OPEN"),
        "windowsAptOpen": raw["dataset_origin"].eq("WINDOWS_APT_2025_OPEN"),
    }.items():
        selected = mask & source_mask
        score = _score(model, features.loc[selected])
        result[name] = {"rows": int(selected.sum()), **metrics(target.loc[selected], score >= threshold)}
    return result


def main() -> None:
    print("Loading controlled v8 datasets", flush=True)
    controlled_raw, controlled_features = _controlled_data()
    print(f"Controlled rows: {len(controlled_raw)}", flush=True)

    print("Loading Windows-APT 2025 v4", flush=True)
    windows_apt_all, windows_apt_audit = load_windows_apt_temporal(
        WINDOWS_APT_DIR, max_rows_per_label_split=1_000
    )
    print(
        f"Selected open rows: {len(windows_apt_all)}; "
        f"sessions: {windows_apt_all['scenario_id'].nunique()}",
        flush=True,
    )
    windows_apt_all["dataset_origin"] = "WINDOWS_APT_2025_OPEN"
    print("Building Windows-APT temporal features", flush=True)
    windows_apt_features_all = add_session_temporal_features(windows_apt_all)
    print("Windows-APT temporal features ready", flush=True)
    selected_open = windows_apt_all["selected_for_v9"].astype(bool)
    windows_apt_raw = windows_apt_all.loc[selected_open].reset_index(drop=True)
    windows_apt_features = windows_apt_features_all.loc[selected_open].reset_index(drop=True)

    raw = pd.concat([controlled_raw, windows_apt_raw], ignore_index=True, sort=False).fillna("")
    features = pd.concat(
        [controlled_features, windows_apt_features], ignore_index=True, sort=False
    ).fillna(0)
    target = raw["reviewer_label"].eq("MALICIOUS_APT").astype(int)
    parts = {name: raw["session_split"].eq(name) for name in ("TRAIN", "VALIDATION", "TEST")}
    groups = raw.loc[parts["TRAIN"], "scenario_id"]
    if groups.nunique() < 5:
        raise RuntimeError("Need at least five independent Train sessions for grouped CV")

    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    print(
        "Combined split rows: "
        + json.dumps({name: int(mask.sum()) for name, mask in parts.items()}),
        flush=True,
    )
    scorer = make_scorer(fbeta_score, beta=2, zero_division=0)
    fitted = {}
    validation_results = {}
    cv_results = {}
    validation_features = features.loc[parts["VALIDATION"]]
    validation_target = target.loc[parts["VALIDATION"]]

    # V9 deliberately extends the selected v8 Bagging family instead of rerunning
    # every unrelated research candidate. This keeps the comparison controlled:
    # the data provenance changes, while the model family and search grid remain
    # directly comparable with v8.
    v9_candidates = {
        name: value for name, value in candidate_search_space().items()
        if name == "bagging"
    }
    for name, (candidate, parameter_grid) in v9_candidates.items():
        print(f"Training v9 candidate: {name}", flush=True)
        search = GridSearchCV(
            candidate, parameter_grid, scoring=scorer, refit=True, cv=cv,
            n_jobs=1, return_train_score=True,
        )
        search.fit(features.loc[parts["TRAIN"]], target.loc[parts["TRAIN"]], groups=groups)
        model = search.best_estimator_
        score = _score(model, validation_features)
        threshold = select_threshold(validation_target.to_numpy(), score)
        validation_results[name] = {
            "threshold": threshold,
            **metrics(validation_target, score >= threshold),
            "byScope": _controlled_open_metrics(
                raw, target, features, parts["VALIDATION"], model, threshold
            ),
        }
        best_index = int(search.best_index_)
        cv_results[name] = {
            "bestParams": search.best_params_,
            "meanTrainF2": float(search.cv_results_["mean_train_score"][best_index]),
            "meanCvF2": float(search.best_score_),
            "stdCvF2": float(search.cv_results_["std_test_score"][best_index]),
        }
        fitted[name] = model

    # Protect v8 behavior: maximize the weaker of controlled and open Validation
    # F2 values before considering aggregate metrics and Train-CV tie-breakers.
    selected_name = max(validation_results, key=lambda name: (
        min(
            validation_results[name]["byScope"]["controlled"]["f2"],
            validation_results[name]["byScope"]["windowsAptOpen"]["f2"],
        ),
        validation_results[name]["f2"],
        validation_results[name]["byScope"]["controlled"]["recall"],
        validation_results[name]["byScope"]["windowsAptOpen"]["recall"],
        cv_results[name]["meanCvF2"],
        -cv_results[name].get("stdCvF2", 0.0),
    ))
    model = fitted[selected_name]
    threshold = float(validation_results[selected_name]["threshold"])
    selected_validation_score = _score(model, validation_features)
    escalation_threshold = select_escalation_threshold(
        validation_target.to_numpy(), selected_validation_score, threshold
    )

    test_score = _score(model, features.loc[parts["TEST"]])
    test_result = metrics(target.loc[parts["TEST"]], test_score >= threshold)
    test_by_scope = _controlled_open_metrics(
        raw, target, features, parts["TEST"], model, threshold
    )
    test_by_origin = _origin_metrics(
        raw, target, features, parts["TEST"], model, threshold
    )

    v8_metadata = json.loads(V8_METADATA.read_text(encoding="utf-8"))
    controlled_test = test_by_scope["controlled"]
    promotion_gates = {
        "controlledF2AtLeast": 0.99,
        "controlledRecallAtLeast": 0.98,
        "controlledFalsePositiveRateAtMost": 0.05,
        "windowsAptOpenF2AtLeast": 0.70,
    }
    promotion_checks = {
        "controlledF2": bool(controlled_test["f2"] >= promotion_gates["controlledF2AtLeast"]),
        "controlledRecall": bool(controlled_test["recall"] >= promotion_gates["controlledRecallAtLeast"]),
        "controlledFalsePositiveRate": bool(
            controlled_test["falsePositiveRate"] is not None
            and controlled_test["falsePositiveRate"] <= promotion_gates["controlledFalsePositiveRateAtMost"]
        ),
        "windowsAptOpenF2": bool(
            test_by_scope["windowsAptOpen"]["f2"] >= promotion_gates["windowsAptOpenF2AtLeast"]
        ),
    }
    promotion_eligible = all(promotion_checks.values())

    metadata = {
        "modelVersion": MODEL_VERSION,
        "status": "EXPERIMENTAL_OPEN_DATASET_CANDIDATE",
        "replacesV8": False,
        "fallbackModelVersion": v8_metadata["modelVersion"],
        "selectedModel": selected_name,
        "lockedThreshold": threshold,
        "escalationThreshold": escalation_threshold,
        "labels": {"0": "BENIGN", "1": "MALICIOUS_APT"},
        "scoreSemantics": "experimental temporal classifier score; not calibrated attack probability",
        "features": list(ROBUST_CATEGORICAL + ROBUST_NUMERIC),
        "operationalGates": OPERATIONAL_GATES,
        "datasetProvenance": {
            "controlled": [
                {"origin": origin, "path": str(path.relative_to(ROOT)), "rows": int((raw["dataset_origin"] == origin).sum())}
                for origin, path in CONTROLLED_INPUTS
            ],
            "windowsApt2025": windows_apt_audit.to_dict(),
            "labelCaveat": "Windows-APT labels are derived from published MITRE/Wazuh metadata and are experimental ground truth.",
        },
        "splitRows": {name: int(mask.sum()) for name, mask in parts.items()},
        "validation": validation_results[selected_name],
        "allValidationCandidates": validation_results,
        "trainCrossValidation": {
            "method": "StratifiedGroupKFold", "folds": 5, "group": "scenario_id",
            "selectionMetric": "F2 with controlled/open worst-scope protection",
            "candidatePolicy": "Bagging-only v8-compatible extension",
            "candidates": cv_results,
        },
        "test": test_result,
        "testByScope": test_by_scope,
        "testByOrigin": test_by_origin,
        "promotion": {
            "eligible": promotion_eligible,
            "gates": promotion_gates,
            "checks": promotion_checks,
            "policy": "Keep v8 active unless every gate passes and deployment is explicitly changed.",
        },
        "limitations": [
            "v9 remains experimental and does not overwrite v8",
            "Windows-APT MITRE/Wazuh tags are experimental labels, not independent analyst ground truth",
            "endpoint events expand the training domain beyond the three original temporal families",
            "unreadable antivirus-blocked source files are disclosed in datasetProvenance",
            "scores are not calibrated attack probabilities",
        ],
    }
    OUTPUT.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, OUTPUT / "model.joblib")
    (OUTPUT / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()

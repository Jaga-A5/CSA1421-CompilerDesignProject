"""Phase 14: Labelled Dataset Evaluation computing Precision, Recall, F1, and Timing."""

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app.compiler.parser import PythonParser
from backend.app.compiler.taint_engine import TaintAnalyzer
from backend.app.security.engine import SecurityEngine
from sample_dataset.vulnerable.vuln_suite import VULNERABLE_SAMPLES
from sample_dataset.secure.safe_suite import SECURE_SAMPLES


def evaluate_dataset():
    parser = PythonParser()
    taint = TaintAnalyzer()
    engine = SecurityEngine()

    tp = fp = tn = fn = 0
    t0 = time.perf_counter()

    for name, code, expected_type in VULNERABLE_SAMPLES:
        parsed = parser.parse(code, f"{name}.py")
        flows = taint.analyze(parsed["tree"])
        res = engine.scan(code, parsed["tree"], flows, f"{name}.py")
        found_types = {f["type"] for f in res["findings"]}
        if expected_type in found_types:
            tp += 1
        else:
            fn += 1

    for name, code in SECURE_SAMPLES:
        parsed = parser.parse(code, f"{name}.py")
        flows = taint.analyze(parsed["tree"])
        res = engine.scan(code, parsed["tree"], flows, f"{name}.py")
        if len(res["findings"]) == 0:
            tn += 1
        else:
            fp += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "elapsed_ms": elapsed_ms,
    }


def test_sast_benchmark_accuracy():
    metrics = evaluate_dataset()
    print(f"\nEvaluation Metrics: {metrics}")
    assert metrics["tp"] == len(VULNERABLE_SAMPLES)
    assert metrics["fp"] == 0
    assert metrics["precision"] >= 0.95
    assert metrics["recall"] >= 0.95
    assert metrics["f1"] >= 0.95

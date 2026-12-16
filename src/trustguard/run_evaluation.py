import json
from pathlib import Path
from evaluator import TrustEvaluator

if __name__ == "__main__":
    artifact = "../../dist/securebuildguard-0.1.0-py3-none-any.whl"
    manifest = "../../manifest.json"
    sbom = "../../reports/sbom.spdx.json"
    trivy = "../../reports/trivy-report.json"
    repo = "vrmi17/SecureBuildGuard"

    evaluator = TrustEvaluator(artifact, manifest, sbom, trivy, repo)
    report = evaluator.evaluate()

    with open("../../reports/trust_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)

    print("[FILE] Отчет сохранен в reports/trust_report.json")
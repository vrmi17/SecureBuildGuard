import json
import subprocess
import hashlib
from pathlib import Path

class TrustEvaluator:
    def __init__(self, artifact_path, manifest_path, sbom_path, trivy_path, repo_name):
        self.artifact_path = Path(artifact_path)
        self.manifest_path = Path(manifest_path)
        self.sbom_path = Path(sbom_path)
        self.trivy_path = Path(trivy_path)
        self.repo_name = repo_name

    def check_sha256(self):
        if not self.manifest_path.exists():
            return False, "Манифест не найден"
        with open(self.manifest_path, 'r') as f:
            manifest = json.load(f)
        expected_hash = manifest.get("digest")
        if not expected_hash:
            return False, "В манифесте нет хеша"
        sha256_hash = hashlib.sha256()
        with open(self.artifact_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        actual_hash = sha256_hash.hexdigest()
        if actual_hash == expected_hash:
            return True, "Хеш совпадает"
        return False, f"Хеш не совпадает! Ожидался {expected_hash[:10]}..., получен {actual_hash[:10]}..."

    def check_sbom(self):
        if not self.sbom_path.exists():
            return False, "SBOM файл не найден"
        try:
            with open(self.sbom_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if "spdxVersion" in data and "packages" in data:
                return True, f"SBOM валиден. Найдено пакетов: {len(data['packages'])}"
            return False, "SBOM имеет неверный формат"
        except json.JSONDecodeError:
            return False, "SBOM не является валидным JSON"

    def check_trivy(self):
        if not self.trivy_path.exists():
            return False, "Отчет Trivy не найден"
        try:
            with open(self.trivy_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            vulnerabilities = data.get("Results", [])
            critical_found = False
            for result in vulnerabilities:
                vulns = result.get("Vulnerabilities", [])
                for v in vulns:
                    if v.get("Severity") in ["CRITICAL", "HIGH"]:
                        critical_found = True
                        break
            if critical_found:
                return False, "Обнаружены уязвимости HIGH/CRITICAL"
            return True, "Уязвимостей HIGH/CRITICAL не найдено"
        except Exception as e:
            return False, f"Ошибка чтения отчета Trivy: {e}"

    def check_slsa(self):
        try:
            result = subprocess.run(
                ["gh", "attestation", "verify", str(self.artifact_path), "--repo", self.repo_name],
                capture_output=True, text=True, check=False
            )
            if result.returncode == 0:
                return True, "SLSA Provenance подтвержден"
            return False, f"SLSA не подтвержден: {result.stderr.strip()}"
        except FileNotFoundError:
            return False, "Утилита 'gh' не найдена"

    def check_git(self):
        git_dir = Path("../../.git")
        if git_dir.exists():
            return True, "Связь с Git репозиторием установлена"
        return False, "Проект не является Git-репозиторием"

    def evaluate(self):
        print(f"[*] Начинаем оценку доверия для: {self.artifact_path.name}")
        results = {"artifact": self.artifact_path.name, "checks": {}}

        status, msg = self.check_sha256()
        results["checks"]["sha256"] = {"status": "passed" if status else "failed", "message": msg}
        print(f"  [{'OK' if status else 'FAIL'}] SHA-256: {msg}")

        status, msg = self.check_sbom()
        results["checks"]["sbom"] = {"status": "passed" if status else "failed", "message": msg}
        print(f"  [{'OK' if status else 'FAIL'}] SBOM: {msg}")

        status, msg = self.check_trivy()
        results["checks"]["trivy"] = {"status": "passed" if status else "failed", "message": msg}
        print(f"  [{'OK' if status else 'FAIL'}] Trivy: {msg}")

        status, msg = self.check_slsa()
        results["checks"]["slsa"] = {"status": "passed" if status else "failed", "message": msg}
        print(f"  [{'OK' if status else 'FAIL'}] SLSA: {msg}")

        status, msg = self.check_git()
        results["checks"]["git"] = {"status": "passed" if status else "failed", "message": msg}
        print(f"  [{'OK' if status else 'FAIL'}] Git: {msg}")

        all_passed = all(check["status"] == "passed" for check in results["checks"].values())
        results["overall_status"] = "trusted" if all_passed else "untrusted"

        print("\n" + "="*40)
        print(f"ИТОГОВЫЙ СТАТУС: {results['overall_status'].upper()}")
        print("="*40)
        return results
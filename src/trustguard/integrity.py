
import hashlib
import json

from pathlib import Path


def calculate_sha256(file_path: str) -> str:
    """
    Вычисляет SHA-256 файла.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Файл не найден: {path}"
        )

    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(65536),
            b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_manifest(
    file_path: str,
    manifest_path: str
) -> dict:
    """
    Создает манифест целостности файла.
    """

    path = Path(file_path)

    digest = calculate_sha256(str(path))

    manifest = {
        "schema_version": 1,
        "algorithm": "sha256",
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "digest": digest
    }

    output = Path(manifest_path)
    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output.write_text(
        json.dumps(
            manifest,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    return manifest


def verify_manifest(
    file_path: str,
    manifest_path: str
) -> bool:
    """
    Проверяет целостность файла
    по сохраненному манифесту.
    """

    path = Path(file_path)
    manifest_file = Path(manifest_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Файл не найден: {path}"
        )

    if not manifest_file.is_file():
        raise FileNotFoundError(
            f"Манифест не найден: {manifest_file}"
        )

    manifest = json.loads(
        manifest_file.read_text(
            encoding="utf-8"
        )
    )

    if manifest.get("algorithm") != "sha256":
        raise ValueError(
            "Неподдерживаемый алгоритм хеширования"
        )

    if manifest.get("file") != path.name:
        return False

    actual_digest = calculate_sha256(
        str(path)
    )

    actual_size = path.stat().st_size

    return (
        actual_digest == manifest.get("digest")
        and actual_size == manifest.get("size_bytes")
    )
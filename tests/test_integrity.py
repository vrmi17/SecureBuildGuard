
from trustguard.integrity import (
    calculate_sha256,
    create_manifest,
    verify_manifest
)


def test_calculate_sha256(tmp_path):

    file = tmp_path / "test.txt"

    file.write_text(
        "SecureBuildGuard",
        encoding="utf-8"
    )

    result = calculate_sha256(str(file))

    assert len(result) == 64


def test_create_manifest(tmp_path):

    file = tmp_path / "test.txt"
    manifest = tmp_path / "manifest.json"

    file.write_text(
        "Original content",
        encoding="utf-8"
    )

    result = create_manifest(
        str(file),
        str(manifest)
    )

    assert result["algorithm"] == "sha256"
    assert result["file"] == "test.txt"
    assert manifest.exists()


def test_successful_verification(tmp_path):

    file = tmp_path / "test.txt"
    manifest = tmp_path / "manifest.json"

    file.write_text(
        "Original content",
        encoding="utf-8"
    )

    create_manifest(
        str(file),
        str(manifest)
    )

    assert verify_manifest(
        str(file),
        str(manifest)
    ) is True


def test_modified_file_detection(tmp_path):

    file = tmp_path / "test.txt"
    manifest = tmp_path / "manifest.json"

    file.write_text(
        "Original content",
        encoding="utf-8"
    )

    create_manifest(
        str(file),
        str(manifest)
    )

    file.write_text(
        "Modified content",
        encoding="utf-8"
    )

    assert verify_manifest(
        str(file),
        str(manifest)
    ) is False
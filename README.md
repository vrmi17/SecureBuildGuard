
# SecureBuildGuard

## Назначение проекта

SecureBuildGuard — учебная система контроля целостности
программных артефактов и повышения доверия к процессу
сборки программного обеспечения.

## Основные функции

- Вычисление SHA-256.
- Создание манифестов целостности.
- Проверка программных файлов.
- Обнаружение изменений содержимого.
- Автоматическое тестирование.
- Формирование SBOM.
- Проверка происхождения сборки на основе SLSA.

## Используемые технологии

- Python
- Git
- GitHub
- GitHub Actions
- Trivy
- Syft
- SLSA Provenance

## Запуск

Создание манифеста:

    trustguard create sample.txt -o manifest.json

Проверка файла:

    trustguard verify sample.txt -m manifest.json

Запуск тестов:

    python -m pytest -v
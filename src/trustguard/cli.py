
import argparse
import json
import sys

from trustguard.integrity import (
    create_manifest,
    verify_manifest,
)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "SecureBuildGuard — система контроля "
            "целостности программных артефактов"
        )
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # Команда создания манифеста
    create_parser = subparsers.add_parser(
        "create",
        help="Создать манифест целостности"
    )

    create_parser.add_argument(
        "file",
        help="Путь к проверяемому файлу"
    )

    create_parser.add_argument(
        "manifest",
        help="Путь для сохранения манифеста"
    )

    # Команда проверки целостности
    verify_parser = subparsers.add_parser(
        "verify",
        help="Проверить целостность файла"
    )

    verify_parser.add_argument(
        "file",
        help="Путь к проверяемому файлу"
    )

    verify_parser.add_argument(
        "manifest",
        help="Путь к манифесту"
    )

    args = parser.parse_args()

    try:
        if args.command == "create":
            result = create_manifest(
                args.file,
                args.manifest
            )

            print(
                json.dumps(
                    result,
                    indent=4,
                    ensure_ascii=False
                )
            )

            print("\nМанифест успешно создан.")

        elif args.command == "verify":
            result = verify_manifest(
                args.file,
                args.manifest
            )

            if result:
                print(
                    "ПРОВЕРКА УСПЕШНА: "
                    "целостность подтверждена."
                )
            else:
                print(
                    "ОШИБКА: обнаружено изменение файла!"
                )
                sys.exit(1)

    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        print(f"ОШИБКА: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
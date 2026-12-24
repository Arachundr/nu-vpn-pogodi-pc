"""Сборка чистого архива для распространения из dist/.

Только стандартная библиотека. Ничего в dist/ не удаляет и не меняет.
"""

import argparse
import fnmatch
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "dist"
AUDIT = ROOT / "_audit"
DEFAULT_SETTINGS = AUDIT / "settings.default.json"
RELEASE_DIR = AUDIT / "release"

EXCLUDE_EXACT = {
    "config/settings.json",
    "config/install_id.txt",
    "config/bridge_token.txt",
    "config/proxybridge_owned.txt",
    "config/system_proxy_backup.json",
    "config/anonvpn_cache.json",
    "bridge/catalog_cache.json",
    # legacy build from before the rebrand: never ship it next to NuVpnPogodi.exe
    "BunnySwitch.exe",
    "BunnySwitch.exe.config",
    "BunnySwitch.ico",
}
EXCLUDE_PATTERNS = ("*.old", "*.bak*", "*.tmp", "*.log", ".ds_store")


def is_excluded(rel):
    if rel == "logs" or rel.startswith("logs/"):
        return True
    if rel in EXCLUDE_EXACT:
        return True
    if rel.startswith("bridge/__pycache__/"):
        return True
    name = rel.rsplit("/", 1)[-1].lower()
    return any(fnmatch.fnmatch(name, pat) for pat in EXCLUDE_PATTERNS)


def collect_files():
    files = []
    for dirpath, _dirnames, filenames in os.walk(SOURCE):
        for filename in filenames:
            path = Path(dirpath) / filename
            rel = path.relative_to(SOURCE).as_posix()
            if not is_excluded(rel):
                files.append((rel, path))
    files.sort(key=lambda item: item[0])
    return files


def build_zip(files, default_bytes, out_path):
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, path in files:
            zf.write(path, rel)
        # Чистые настройки вместо settings.json владельца.
        zf.writestr("config/settings.json", default_bytes)


def verify_zip(out_path, default_bytes):
    problems = []
    with zipfile.ZipFile(out_path) as zf:
        names = zf.namelist()
        if any("install_id" in name for name in names):
            problems.append("в архиве есть запись install_id")
        if any(name.endswith(("bridge_token.txt", "proxybridge_owned.txt"))
               for name in names):
            problems.append("в архиве остался служебный токен/маркер")
        if "config/install_id.txt" in names:
            problems.append("в архиве есть config/install_id.txt")
        if "config/settings.json" not in names:
            problems.append("в архиве нет config/settings.json")
        elif zf.read("config/settings.json") != default_bytes:
            problems.append("config/settings.json не совпадает с дефолтным")
    return names, problems


def main():
    parser = argparse.ArgumentParser(description="Собрать чистый архив Nu-VPN-pogodi-PC")
    parser.add_argument("--version", default="4.5", help="версия для имени архива")
    args = parser.parse_args()

    if not SOURCE.is_dir():
        print(f"[ОШИБКА] нет папки сборки: {SOURCE}")
        return 1
    if not DEFAULT_SETTINGS.is_file():
        print(f"[ОШИБКА] нет файла чистых настроек: {DEFAULT_SETTINGS}")
        return 1

    default_bytes = DEFAULT_SETTINGS.read_bytes()
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RELEASE_DIR / f"nu-vpn-pogodi-pc-{args.version}-portable.zip"

    files = collect_files()
    build_zip(files, default_bytes, out_path)
    names, problems = verify_zip(out_path, default_bytes)

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print("=" * 52)
    print(" Nu-VPN-pogodi-PC — отчёт сборки")
    print("=" * 52)
    print(f"Версия:       {args.version}")
    print(f"Архив:        {out_path}")
    print(f"Файлов:       {len(names)}")
    print(f"Размер:       {size_mb:.2f} МБ")
    print()
    print("Первые 15 записей:")
    for name in names[:15]:
        print(f"  {name}")
    print()
    print("Проверки:")
    if problems:
        for problem in problems:
            print(f"  [FAIL] {problem}")
        print()
        print("РЕЗУЛЬТАТ: ПРОВАЛ")
        return 1
    print("  [OK] нет config/install_id.txt (и строк install_id в списке)")
    print("  [OK] config/settings.json есть и совпадает с дефолтным")
    print()
    print("РЕЗУЛЬТАТ: ГОТОВО")
    return 0


if __name__ == "__main__":
    sys.exit(main())

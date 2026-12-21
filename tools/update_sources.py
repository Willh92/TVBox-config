"""Update TVBox source files and the existing Box-encrypted config. Currently handles fan.jar."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "qist/tvbox"
REVISION_URL = f"https://api.github.com/repos/{UPSTREAM}/commits/master"
UPSTREAM_SPIDER = re.compile(r"(?:\./)?(jar/fan\.(?:txt|jar));md5;([0-9a-f]{32})", re.IGNORECASE)
LOCAL_JAR_PATHS = {"./jar/fan.jar", "jar/fan.jar"}
SECRET_NAMES = ("TVBOX_CONFIG_KEY", "TVBOX_CONFIG_IV")


def fetch(url: str, limit: int) -> bytes:
    curl = "curl.exe" if os.name == "nt" else "curl"
    command = [
        curl, "--disable", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-time", "30",
        "--max-filesize", str(limit), "--retry", "2", "--user-agent", "TVBox-config-fan-update",
    ]
    github_token = os.environ.get("GITHUB_TOKEN")
    if github_token and url.startswith("https://api.github.com/"):
        command.extend([
            "--header", f"Authorization: Bearer {github_token}",
            "--header", "Accept: application/vnd.github+json",
        ])
    command.append(url)

    env = {
        name: value
        for name, value in os.environ.items()
        if name not in (*SECRET_NAMES, "GITHUB_TOKEN")
    }
    try:
        data = subprocess.run(command, check=True, capture_output=True, env=env).stdout
    except subprocess.CalledProcessError as error:
        reason = error.stderr.decode(errors="replace").strip()
        raise ValueError(f"Could not download {url}: {reason}") from error
    if len(data) > limit:
        raise ValueError(f"Upstream file exceeds {limit} bytes: {url}")
    return data


def download_upstream() -> tuple[str, str, bytes]:
    revision = json.loads(fetch(REVISION_URL, 2 << 20))["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid upstream revision")

    base = f"https://raw.githubusercontent.com/{UPSTREAM}/{revision}"
    metadata = json.loads(fetch(f"{base}/fty.json", 2 << 20))
    spider = metadata.get("spider")
    match = UPSTREAM_SPIDER.fullmatch(spider) if isinstance(spider, str) else None
    if not match:
        raise ValueError("Upstream fty.json has an unexpected spider reference")

    path, expected_md5 = match.groups()
    jar = fetch(f"{base}/{path}", 100 << 20)
    actual_md5 = hashlib.md5(jar, usedforsecurity=False).hexdigest()
    if actual_md5 != expected_md5.lower():
        raise ValueError("Upstream fan JAR does not match the MD5 in fty.json")
    try:
        with ZipFile(BytesIO(jar)) as archive, archive.open("classes.dex") as dex:
            if dex.read(4) != b"dex\n":
                raise ValueError("Upstream fan JAR has an invalid classes.dex")
    except (BadZipFile, KeyError) as error:
        raise ValueError("Upstream fan JAR is missing classes.dex") from error
    return revision, actual_md5, jar


def read_secret(name: str) -> bytes:
    value = os.environ.get(name, "").encode("utf-8")
    if len(value) != AES.block_size:
        raise ValueError(f"{name} must contain the 16-byte value used by Box")
    return value


def encryption_settings(box_dir: Path | None) -> tuple[bytes, bytes]:
    if box_dir is None or any(name in os.environ for name in SECRET_NAMES):
        return read_secret(SECRET_NAMES[0]), read_secret(SECRET_NAMES[1])

    source = (box_dir / "src/main/java/com/willh/Main.java").read_text(encoding="utf-8")
    method = source.partition("public static void toBase64(")[2]
    settings = re.findall(r'"([A-Z]+)"\.replaceAll\("([A-Z])", "([A-Z]+)"\)', method)[:2]
    if len(settings) != 2:
        raise ValueError("Unable to read the Box settings. Set TVBOX_CONFIG_KEY and TVBOX_CONFIG_IV.")
    key, iv = (literal.replace(character, expanded).encode("ascii") for literal, character, expanded in settings)
    if len(key) != AES.block_size or len(iv) != AES.block_size:
        raise ValueError("Box key and IV must both be 16 bytes")
    return key, iv


def unpack_config(encoded: bytes, key: bytes, iv: bytes) -> bytes:
    ciphertext = base64.b64decode(encoded.strip(), validate=True)
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext), AES.block_size)


def pack_config(plain: bytes, key: bytes, iv: bytes) -> bytes:
    ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, AES.block_size))
    return base64.b64encode(ciphertext)


def update_config(plain: bytes, md5: str) -> tuple[bytes, int]:
    document = json.loads(plain)
    if not isinstance(document, dict) or not isinstance(document.get("sites"), list):
        raise ValueError("Decrypted config is missing its sites array")

    fields = [(document, "spider")]
    fields.extend((site, "jar") for site in document["sites"] if isinstance(site, dict))
    found = 0
    changed = 0
    for owner, field in fields:
        value = owner.get(field)
        if not isinstance(value, str):
            continue
        path, *checksum = value.split(";")
        if path not in LOCAL_JAR_PATHS:
            continue
        if checksum and (len(checksum) != 2 or checksum[0].lower() != "md5"):
            raise ValueError(f"Invalid checksum field for {path}")

        found += 1
        if checksum and checksum[1].lower() == md5:
            continue
        owner[field] = f"{path};md5;{md5}"
        changed += 1

    if not found:
        raise ValueError("Decrypted config does not refer to the local fan.jar")
    if not changed:
        return plain, 0
    updated = json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8")
    return updated + (b"\n" if plain.endswith(b"\n") else b""), changed


def replace_files(updates: dict[Path, tuple[bytes, bytes]]) -> None:
    with ExitStack() as stack:
        staged = []
        for path, (previous, updated) in updates.items():
            if path.read_bytes() != previous:
                raise ValueError(f"{path.name} changed during the update")
            temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=".fan-update-", dir=path.parent)))
            new_file, backup = temp / "new", temp / "old"
            new_file.write_bytes(updated)
            backup.write_bytes(previous)
            staged.append((path, new_file, backup))
        replaced = []
        try:
            for path, new_file, backup in staged:
                os.replace(new_file, path)
                replaced.append((path, backup))
        except OSError:
            for path, backup in reversed(replaced):
                os.replace(backup, path)
            raise


def update_repository(root: Path, key: bytes, iv: bytes, box_dir: Path | None = None) -> None:
    config_path = root / "config"
    jar_path = root / "jar" / "fan.jar"
    encoded = config_path.read_bytes()
    try:
        plain = unpack_config(encoded, key, iv)
    except ValueError as error:
        raise ValueError("Could not decrypt config with the supplied Box settings") from error

    previous_jar = jar_path.read_bytes()
    revision, md5, jar = download_upstream()
    updated, changed = update_config(plain, md5)
    files = [
        (jar_path, previous_jar, jar),
        (config_path, encoded, pack_config(updated, key, iv) if changed else encoded),
    ]

    if box_dir is not None:
        box_json = box_dir / "config.json"
        box_base64 = box_dir / "config.base64"
        box_plain = box_json.read_bytes()
        box_updated, box_changed = update_config(box_plain, md5)
        files.extend([
            (box_json, box_plain, box_updated),
            (box_base64, box_base64.read_bytes(), pack_config(box_updated, key, iv)),
        ])

    updates = {path: (previous, after) for path, previous, after in files if previous != after}
    replace_files(updates)
    print(f"{UPSTREAM}@{revision[:12]} fan.jar MD5 {md5}")
    if updates:
        print(f"Updated {changed} repository config references.")
        if box_dir is not None:
            print(f"Updated {box_changed} local Box config references.")
    else:
        print("Already up to date.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--box-dir", type=Path, help="Also update config.json and config.base64 in the local Box project")
    args = parser.parse_args()
    try:
        key, iv = encryption_settings(args.box_dir)
        update_repository(ROOT, key, iv, args.box_dir)
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(f"Fan update failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

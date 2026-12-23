"""Fetch the ingest schemas of the pinned ledger release into vendor/ledger-schemas/<version>."""

import io
import re
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, cast

PIN = re.compile(r'^LEDGER_SCHEMA_VERSION = "(\d+\.\d+\.\d+)"$', re.MULTILINE)
TARGET = Path("vendor/ledger-schemas")

if TYPE_CHECKING:
    from http.client import HTTPResponse


def pinned_version() -> str:
    pin = PIN.search(Path("mise.toml").read_text(encoding="utf-8"))
    if pin is None:
        raise ValueError("mise.toml does not pin LEDGER_SCHEMA_VERSION")
    return pin.group(1)


def ingest_schemas(archive: bytes, version: str) -> dict[str, bytes]:
    directory = PurePosixPath(f"ledger-{version}/why/contracts/ingest")
    schemas: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        for member in source:
            path = PurePosixPath(member.name)
            if member.isfile() and path.parent == directory and path.name.endswith(".schema.json"):
                content = source.extractfile(member)
                if content is not None:
                    schemas[path.name] = content.read()
    if not schemas:
        raise ValueError(f"The ledger archive holds no ingest schemas in {directory}")
    return schemas


def main() -> int:
    version = pinned_version()
    url = f"https://github.com/please-behave/ledger/archive/refs/tags/v{version}.tar.gz"
    with cast("HTTPResponse", urllib.request.urlopen(url, timeout=60)) as response:
        schemas = ingest_schemas(response.read(), version)
    shutil.rmtree(TARGET, ignore_errors=True)
    target = TARGET / version
    target.mkdir(parents=True)
    for name, content in schemas.items():
        _ = (target / name).write_bytes(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())

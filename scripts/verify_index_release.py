"""Verify and download a published release against the original build hashes."""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


INDEXES = {"testpypi": "https://test.pypi.org", "pypi": "https://pypi.org"}


def verify_index(index: str, version: str, checksum_path: Path, destination: Path) -> None:
    expected_names = {f"agent_roi-{version}-py3-none-any.whl", f"agent_roi-{version}.tar.gz"}
    expected = {}
    for line in checksum_path.read_text(encoding="utf-8").splitlines():
        digest, filename = line.split()
        if filename in expected:
            raise ValueError(f"Duplicate checksum for {filename}")
        expected[filename] = digest
    if expected.keys() != expected_names:
        raise ValueError("Expected checksums for both release distributions")

    url = f"{INDEXES[index]}/pypi/agent-roi/{version}/json"
    for attempt in range(6):
        try:
            with urlopen(url, timeout=15) as response:
                listing = json.load(response)
            files = {item["filename"]: item for item in listing["urls"]}
            if expected_names <= files.keys():
                break
        except URLError as error:
            if attempt == 5:
                raise RuntimeError(f"Could not read the {index} release listing") from error
        if attempt < 5:
            time.sleep(10)
    else:
        raise RuntimeError(f"Both distributions must be visible on {index}")

    if listing["info"]["version"] != version or files.keys() != expected_names:
        raise ValueError(f"Unexpected version or distribution set on {index}")

    destination.mkdir(parents=True, exist_ok=True)
    for filename, digest in expected.items():
        release_file = files[filename]
        if release_file["yanked"] or release_file["digests"]["sha256"] != digest:
            raise ValueError(f"Unexpected hash or yanked file in {index}: {filename}")
        with urlopen(release_file["url"], timeout=30) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Downloaded bytes failed verification: {filename}")
        (destination / filename).write_bytes(data)
        print(f"Verified {filename} on {index}: {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", choices=INDEXES, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--checksums", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    args = parser.parse_args()
    verify_index(args.index, args.version, args.checksums, args.dest)

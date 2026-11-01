#!/usr/bin/env python3
"""Create a DFRWS 2007 diskviz key from the official sector layout."""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import sys
from pathlib import Path

from dfrws import CHALLENGES, METADATA_2007, TESTS, prepare_data, verify
from dfrws_score import BLOCK_SIZE, load_expected
from diskviz_key import write_key


def locate(data_dir: Path) -> tuple[Path, Path]:
    """reuse local challenge inputs and obtain missing verified inputs if needed."""
    spec = CHALLENGES["2007"]
    roots = [data_dir / "DFRWS" / "2007", data_dir / "2007", data_dir, TESTS]
    images = [path for root in roots
              for path in (root / "image" / spec["image"], root / spec["image"])]
    image = next((path for path in images if path.is_file()), None)
    if image is None:
        return prepare_data("2007", roots[0] / "image")

    print(f"Checking DFRWS 2007 image: {image}", flush=True)
    verify(image, spec["md5"], "md5", spec["bytes"])
    directories = [path for root in roots for path in
                   (root / "dfrws-data" / "2007", root / "metadata", root / "ground-truth")]
    directories.insert(0, image.parent / "dfrws-data" / "2007")
    metadata = next((path for path in directories
                     if all((path / name).is_file() for name in METADATA_2007)), None)
    if metadata is None:
        _, metadata = prepare_data("2007", image.parent, need_image=False)
    else:
        for name, digest in METADATA_2007.items():
            verify(metadata / name, digest)
    return image, metadata


def generate(image: Path, metadata: Path, output: Path) -> dict:
    """extract complete-file previews and retain their official disk positions."""
    expected = load_expected("2007", metadata)
    complete = [item for item in expected if item.complete]
    total_blocks = image.stat().st_size // BLOCK_SIZE
    references = output / "fullfiles"
    references.mkdir(parents=True, exist_ok=True)
    layout = {}
    records = []
    with image.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        for item in complete:
            if Path(item.name).name != item.name:
                raise ValueError(f"invalid reference filename: {item.name}")
            for file_block, sector in enumerate(item.layout):
                if sector is None or not 0 <= sector < total_blocks:
                    raise ValueError(f"invalid sector for {item.name}")
                if sector in layout:
                    raise ValueError(f"overlapping complete-file sector: {sector}")
                layout[sector] = (f"fullfiles/{item.name}", file_block, file_block == 0)

            data = b"".join(raw[sector * BLOCK_SIZE:(sector + 1) * BLOCK_SIZE]
                            for sector in item.layout)[:item.size]
            digest = hashlib.md5(data).hexdigest()
            if item.md5 and digest != item.md5:
                raise ValueError(f"reference MD5 mismatch for {item.name}")
            target = references / item.name
            if not target.is_file() or target.read_bytes() != data:
                staging = target.with_name(target.name + ".part")
                staging.write_bytes(data)
                staging.replace(target)
            fragments = 1 + sum(right != left + 1
                                for left, right in zip(item.layout, item.layout[1:]))
            records.append({"name": item.name, "bytes": item.size, "blocks": len(item.layout),
                            "fragments": fragments, "md5": digest,
                            "official_md5_verified": bool(item.md5)})

    write_key(output / "actual.img.key", layout, total_blocks, BLOCK_SIZE)
    (output / "basedir.txt").write_text(str(output) + "\n", encoding="utf-8")
    report = {"image": str(image), "metadata": str(metadata), "block_size": BLOCK_SIZE,
              "total_blocks": total_blocks, "mapped_blocks": len(layout),
              "unmapped_blocks": total_blocks - len(layout), "complete_files": len(complete),
              "omitted_incomplete_files": len(expected) - len(complete), "files": records}
    (output / "mapping.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path.home() / "SCALPEL3_DATA")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    image, metadata = locate(args.data_dir.expanduser().resolve())
    report = generate(image, metadata, args.output_dir.expanduser().resolve())
    print(f"actual: {report['complete_files']} complete files, {report['mapped_blocks']} file blocks, "
          f"{report['unmapped_blocks']} unmapped blocks")
    verified = sum(item["official_md5_verified"] for item in report["files"])
    print(f"Official sector layout verified; {verified} file MD5s verified. "
          "The two complete ZIPs have layout entries but no published MD5s.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"dfrws2007 diskviz: {error}", file=sys.stderr)
        raise SystemExit(1)

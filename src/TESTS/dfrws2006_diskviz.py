#!/usr/bin/env python3
"""Create diskviz key files for the DFRWS 2006 image and reference files."""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

from diskviz_key import write_key

BLOCK_SIZE = 512
IMAGE_NAME = "dfrws-2006-challenge.raw"


def locate(data_dir: Path) -> tuple[Path, Path]:
    """locate the verified raw image and extracted reference files."""
    roots = [data_dir / "DFRWS" / "2006", data_dir / "2006", data_dir]
    for root in roots:
        image_candidates = [root / "image" / IMAGE_NAME, root / IMAGE_NAME]
        files_candidates = [root / "ground-truth" / "fullfiles", root / "fullfiles"]
        image = next((path for path in image_candidates if path.is_file()), None)
        files = next((path for path in files_candidates if path.is_dir()), None)
        if image and files:
            return image, files
    raise FileNotFoundError(
        "DFRWS 2006 image/references not found; run TESTS/cmdline.dfrws2006 "
        "--download-only first"
    )


def blocks(data: bytes) -> list[bytes]:
    return [data[offset:offset + BLOCK_SIZE]
            for offset in range(0, len(data), BLOCK_SIZE)]


def block_index(image: bytes) -> dict[bytes, list[int]]:
    result: dict[bytes, list[int]] = defaultdict(list)
    for index, block in enumerate(blocks(image)):
        result[block].append(index)
    return result


def prefix_matches(image_blocks: list[bytes], prefix: bytes) -> list[int]:
    return [index for index, block in enumerate(image_blocks)
            if block[:len(prefix)] == prefix]


def actual_layout(image: bytes, files: list[tuple[str, bytes]]) -> dict[int, tuple[str, int, bool]]:
    """map only reference blocks with one provable image-sector match."""
    image_blocks = blocks(image)
    exact = block_index(image)
    used: set[int] = set()
    layout: dict[int, tuple[str, int, bool]] = {}

    for name, data in files:
        file_blocks = blocks(data)
        options: list[list[int]] = []
        for block_index_number, block in enumerate(file_blocks):
            if block_index_number == len(file_blocks) - 1 and len(data) % BLOCK_SIZE:
                options.append(prefix_matches(image_blocks, block[:len(data) % BLOCK_SIZE]))
            else:
                options.append(list(exact.get(block, ())))

        selected: dict[int, int] = {}
        for block_index_number, choices in enumerate(options):
            if len(choices) == 1 and choices[0] not in used:
                selected[block_index_number] = choices[0]
                used.add(choices[0])

        for block_index_number, disk_block in selected.items():
            layout[disk_block] = (name, block_index_number, block_index_number == 0)
    return layout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path.home() / "SCALPEL3_DATA")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--variant", choices=("actual",), default="actual")
    args = parser.parse_args()
    image_path, files_path = locate(args.data_dir.expanduser().resolve())
    image = image_path.read_bytes()
    files = [(f"fullfiles/{path.name}", path.read_bytes())
             for path in sorted(files_path.iterdir()) if path.is_file()]
    if len(files) != 32:
        raise ValueError(f"expected 32 reference files, found {len(files)}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    total_blocks = (len(image) + BLOCK_SIZE - 1) // BLOCK_SIZE
    layout = actual_layout(image, files)
    write_key(args.output_dir / "actual.img.key", layout, total_blocks, BLOCK_SIZE)
    (args.output_dir / "basedir.txt").write_text(str(files_path.parent) + "\n", encoding="utf-8")
    print(f"actual: {len(layout)} file blocks, {total_blocks - len(layout)} unmapped blocks")
    print(f"image: {image_path} ({len(image)} bytes, {total_blocks} blocks)")
    print(f"references: {files_path} ({len(files)} files)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"dfrws2006 diskviz: {error}", file=sys.stderr)
        raise SystemExit(1)

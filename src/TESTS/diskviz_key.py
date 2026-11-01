"""Write a diskviz key without changing the supplied sector positions."""

from pathlib import Path


def write_key(path: Path, layout: dict[int, tuple[str, int, bool]], total_blocks: int,
              block_size: int) -> None:
    with path.open("w", encoding="utf-8") as output:
        output.write("Configuration:\n")
        output.write(f"# FILES: {len({entry[0] for entry in layout.values()})}\n")
        output.write(f"BLOCKSIZE: {block_size}\n")
        output.write("------------\n")
        for disk_block in range(total_blocks):
            entry = layout.get(disk_block)
            if entry is None:
                block_type, name, file_block = "UNMAPPED", "NONE", -1
            else:
                name, file_block, is_header = entry
                block_type = "HEADER" if is_header else "FILE"
            output.write(f"[ {block_type:>8} | {name} | {file_block}] {disk_block}\n")

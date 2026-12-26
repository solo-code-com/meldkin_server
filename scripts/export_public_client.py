#!/usr/bin/env python3
"""Exports the public open-source Meldkin Desktop client workspace.

Copies only whitelisted public client files (meldkin-protocol, meldkin-desktop,
skills-catalog, docs/WIRE_PROTOCOL.md, packaging/public-client) into `--out`,
preserving `.git/` if present at the destination, and runs `cargo test --workspace`.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def clean_destination_preserving_git(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for item in dest.iterdir():
        if item.name == ".git":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()


def copy_tree(src: Path, dst: Path) -> None:
    if not src.exists():
        raise FileNotFoundError(f"missing source path: {src}")
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("target", ".git", "__pycache__", "*.pyc"),
    )


def export_public_client(out_dir: Path, run_tests: bool = True) -> None:
    clean_destination_preserving_git(out_dir)

    copy_tree(REPO_ROOT / "crates" / "meldkin-protocol", out_dir / "crates" / "meldkin-protocol")
    copy_tree(REPO_ROOT / "crates" / "meldkin-desktop", out_dir / "crates" / "meldkin-desktop")
    copy_tree(REPO_ROOT / "crates" / "meldkin-tauri", out_dir / "crates" / "meldkin-tauri")
    copy_tree(REPO_ROOT / "skills-catalog", out_dir / "skills-catalog")

    docs_dst = out_dir / "docs"
    docs_dst.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "docs" / "WIRE_PROTOCOL.md", docs_dst / "WIRE_PROTOCOL.md")

    pkg_root = REPO_ROOT / "packaging" / "public-client"
    shutil.copy2(pkg_root / "Cargo.toml.template", out_dir / "Cargo.toml")
    shutil.copy2(pkg_root / "LICENSE", out_dir / "LICENSE")
    shutil.copy2(pkg_root / "SECURITY.md", out_dir / "SECURITY.md")
    shutil.copy2(pkg_root / "README.md", out_dir / "README.md")
    copy_tree(pkg_root / ".github", out_dir / ".github")

    gitignore_src = REPO_ROOT / ".gitignore"
    if gitignore_src.is_file():
        shutil.copy2(gitignore_src, out_dir / ".gitignore")
    else:
        (out_dir / ".gitignore").write_text("/target\nCargo.lock\n", encoding="utf-8")

    env = os.environ.copy()
    cargo_bin = Path.home() / ".cargo" / "bin"
    if cargo_bin.is_dir():
        env["PATH"] = f"{cargo_bin}{os.pathsep}{env.get('PATH', '')}"

    if run_tests:
        print(f"Running `cargo test --workspace` in {out_dir} ...")
        res = subprocess.run(["cargo", "test", "--workspace"], cwd=out_dir, env=env, check=False)
        if res.returncode != 0:
            raise SystemExit(res.returncode)
    else:
        print(f"Generating `Cargo.lock` in {out_dir} ...")
        res = subprocess.run(["cargo", "generate-lockfile"], cwd=out_dir, env=env, check=False)
        if res.returncode != 0:
            raise SystemExit(res.returncode)

    print(f"Public client exported cleanly to {out_dir}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Export solo-code-com/meldkin_client workspace")
    parser.add_argument(
        "--out",
        default=r"F:\Project\meldkin_client",
        help="Target directory for the exported public client repository",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip running `cargo test --workspace` in the exported directory",
    )
    args = parser.parse_args()
    export_public_client(Path(args.out).resolve(), run_tests=not args.skip_tests)
    return 0


if __name__ == "__main__":
    sys.exit(main())

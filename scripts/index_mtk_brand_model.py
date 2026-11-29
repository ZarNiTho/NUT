#!/usr/bin/env python3
"""
Indexes ZarNiTho/NUT/MtkBrandModel/ directly into main.json["mtk"]["brand_models"],
verifies AES-256-CBC decryption integrity for every .enc file, strips any leaked
MtkBrandModel paths from QC manifests, and optionally purges 0-byte / junk files.

Schema is 100% aligned with Android LoaderManifestJsonParser.kt & MtkBrandModelResolver.kt:
- Auto Detect MTK (Da/ + Preloader/ + payloads/) only uses category in {"da", "preloader", "payload"}.
- Brand/Model MTK uses category in {"brand_model_da", "brand_model_auth", "brand_model_preloader", "brand_model_link"}
  so Auto Detect is never polluted while Brand/Model loads straight from main.json with zero GitHub API calls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MTK_CHIP_RE = re.compile(r"(MT\d{4}[A-Z]?)", re.IGNORECASE)

JUNK_EXTS = {
    ".url", ".rtf", ".mk", ".zip", ".rar", ".7z", ".tar", ".gz",
    ".xz", ".ini", ".db", ".ds_store", ".exe", ".apk", ".pdf",
}
SKIP_EXTS = JUNK_EXTS | {".txt", ".xml", ".md", ".json", ".gitkeep", ".log"}


def url_for(repo: str, branch: str, rel: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{quote(rel, safe='/')}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decrypt_verify(enc_data: bytes, aes_key: bytes) -> bytes:
    if len(enc_data) < 32 or (len(enc_data) - 16) % 16 != 0:
        raise ValueError(f"Invalid ciphertext size={len(enc_data)}")
    iv, ct = enc_data[:16], enc_data[16:]
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def classify_mtk_brand_file(clean_name: str) -> str | None:
    low = clean_name.lower()
    if low.endswith(".link"):
        return "brand_model_link"
    if low.endswith(".auth") or low.endswith(".vivk_auth"):
        return "brand_model_auth"
    if "preloader" in low and low.endswith((".bin", ".img", ".patched")):
        return "brand_model_preloader"
    if low.endswith(".bin"):
        return "brand_model_da"
    return None


def purge_junk_files(mtk_bm_dir: Path) -> dict[str, int]:
    removed = Counter()
    for p in sorted(mtk_bm_dir.rglob("*")):
        if not p.is_file():
            continue
        low = p.name.lower()
        clean_low = low[:-4] if low.endswith(".enc") else low
        ext = Path(clean_low).suffix.lower()
        size = p.stat().st_size

        if ext in JUNK_EXTS:
            p.unlink()
            removed["junk_ext"] += 1
        elif size == 0 and ext in (".bin", ".auth", ".vivk_auth", ".img"):
            p.unlink()
            removed["zero_byte_bin"] += 1

    # Remove empty folders left behind
    for d in sorted(mtk_bm_dir.rglob("*"), reverse=True):
        if d.is_dir():
            try:
                next(d.iterdir())
            except StopIteration:
                d.rmdir()
                removed["empty_dir"] += 1
    return dict(removed)


def index_mtk_brand_model(
    repo_root: Path,
    repo_name: str,
    branch: str,
    aes_key: bytes | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    mtk_bm_dir = repo_root / "MtkBrandModel"
    entries: list[dict[str, Any]] = []
    if not mtk_bm_dir.is_dir():
        return entries, {"folders": 0, "files": 0, "broken_links": 0, "bad_enc": 0}

    folders_seen: set[str] = set()
    by_category: Counter[str] = Counter()
    by_brand: Counter[str] = Counter()
    bad_enc = 0
    zero_skipped = 0
    link_refs: list[tuple[str, str]] = []

    for p in sorted(mtk_bm_dir.rglob("*")):
        if not p.is_file() or p.name.startswith("."):
            continue

        rel = p.relative_to(repo_root).as_posix()
        parts = rel.split("/")
        if len(parts) < 4:
            continue

        brand = parts[1]
        model = parts[2]
        fname = parts[-1]
        is_enc = fname.lower().endswith(".enc")
        clean_name = fname[:-4] if is_enc else fname
        clean_ext = Path(clean_name).suffix.lower()

        if clean_ext in SKIP_EXTS:
            continue

        category = classify_mtk_brand_file(clean_name)
        if category is None:
            continue

        file_size = p.stat().st_size

        # .link files are intentionally 0-byte pointer filenames (e.g. vivo.v2026.link)
        if category == "brand_model_link":
            base = clean_name[:-5]
            if "." not in base:
                continue
            target_brand, target_model = base.split(".", 1)
            link_refs.append((rel, f"{target_brand}/{target_model}"))
            folders_seen.add(f"{brand}/{model}")
            by_category[category] += 1
            by_brand[brand] += 1
            entries.append({
                "id": f"mtkbm_link_{len(entries)}",
                "name": fname,
                "path": rel,
                "url": url_for(repo_name, branch, rel),
                "repo": repo_name,
                "brand": brand,
                "model": model,
                "models": [model],
                "encrypted": False,
                "size": 0,
                "sha256": "",
                "chipset": "",
                "hw_code": "",
                "category": category,
            })
            continue

        # Skip 0-byte or corrupt binary files
        if file_size < 32:
            zero_skipped += 1
            continue

        raw_disk_bytes = p.read_bytes()
        raw_size = file_size
        raw_sha256 = sha256_bytes(raw_disk_bytes)

        if is_enc and aes_key is not None:
            try:
                dec_bytes = decrypt_verify(raw_disk_bytes, aes_key)
                raw_size = len(dec_bytes)
                raw_sha256 = sha256_bytes(dec_bytes)
            except Exception as e:
                print(f"[index_mtk_brand_model] WARN: corrupt .enc skipped: {rel} ({e})")
                bad_enc += 1
                continue

        chip_match = MTK_CHIP_RE.search(f"{model}/{clean_name}")
        chipset = chip_match.group(1).upper() if chip_match else ""

        folders_seen.add(f"{brand}/{model}")
        by_category[category] += 1
        by_brand[brand] += 1

        entries.append({
            "id": f"mtkbm_{len(entries)}",
            "name": fname,
            "path": rel,
            "url": url_for(repo_name, branch, rel),
            "repo": repo_name,
            "brand": brand,
            "model": model,
            "models": [model],
            "encrypted": is_enc,
            "size": raw_size,
            "file_size": file_size,
            "sha256": raw_sha256,
            "chipset": chipset,
            "hw_code": "",
            "category": category,
        })

    # Audit broken .link targets
    folders_lower = {f.lower() for f in folders_seen}
    broken_links = [
        (src, tgt) for src, tgt in link_refs if tgt.lower() not in folders_lower
    ]
    if broken_links:
        print(f"[index_mtk_brand_model] WARN: {len(broken_links)} broken .link target(s):")
        for src, tgt in broken_links[:10]:
            print(f"  - {src} -> {tgt}")

    summary = {
        "folders": len(folders_seen),
        "files": len(entries),
        "by_category": dict(by_category),
        "by_brand": dict(sorted(by_brand.items())),
        "zero_skipped": zero_skipped,
        "bad_enc": bad_enc,
        "broken_links": len(broken_links),
    }
    return entries, summary


def sanitize_qc_leaks(repo_root: Path, main_data: dict[str, Any]) -> int:
    removed = 0
    qc_loaders = main_data.get("qualcomm", {}).get("loaders", {})
    if isinstance(qc_loaders, dict):
        for brand_key in list(qc_loaders.keys()):
            items = qc_loaders[brand_key]
            if not isinstance(items, list):
                continue
            kept = [
                item for item in items
                if not str(item.get("path", "")).startswith("MtkBrandModel/")
            ]
            removed += len(items) - len(kept)
            if kept:
                qc_loaders[brand_key] = kept
            else:
                del qc_loaders[brand_key]

    if removed > 0 and isinstance(main_data.get("stats"), dict):
        total_qc = sum(len(v) for v in qc_loaders.values() if isinstance(v, list))
        main_data["stats"]["deduped_qc_loaders"] = total_qc

    # Also clean final_qc.json if present
    fq_path = repo_root / "final_qc.json"
    if fq_path.is_file():
        fq = json.loads(fq_path.read_text(encoding="utf-8"))
        loaders = fq.get("loaders", [])
        if isinstance(loaders, list):
            kept_fq = [
                item for item in loaders
                if not str(item.get("path", "")).startswith("MtkBrandModel/")
            ]
            if len(kept_fq) != len(loaders):
                fq["loaders"] = kept_fq
                if isinstance(fq.get("stats"), dict):
                    fq["stats"]["deduped_qc_loaders"] = len(kept_fq)
                fq_path.write_text(
                    json.dumps(fq, ensure_ascii=False, separators=(",", ":")),
                    encoding="utf-8",
                )
    return removed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-dir", default=".", help="ZarNiTho/NUT repository root")
    ap.add_argument("--repo-name", default=os.environ.get("GITHUB_REPOSITORY", "ZarNiTho/NUT"))
    ap.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", "main"))
    ap.add_argument("--purge-mtk-junk", action="store_true", help="Delete 0-byte bins and .url/.rtf/.mk junk in MtkBrandModel/")
    args = ap.parse_args()

    repo_root = Path(args.repo_dir).resolve()
    main_path = repo_root / "main.json"
    report_path = repo_root / "report.txt"

    if not main_path.is_file():
        raise SystemExit(f"ERROR: {main_path} not found!")

    master_key = (os.environ.get("MASTER_KEY") or os.environ.get("DATA_KEY") or "").strip()
    aes_key = hashlib.sha256(master_key.encode("utf-8")).digest() if master_key else None

    mtk_bm_dir = repo_root / "MtkBrandModel"
    purge_stats: dict[str, int] = {}
    if args.purge_mtk_junk and mtk_bm_dir.is_dir():
        purge_stats = purge_junk_files(mtk_bm_dir)
        print(f"[index_mtk_brand_model] Purged junk: {purge_stats}")

    bm_entries, bm_stats = index_mtk_brand_model(
        repo_root=repo_root,
        repo_name=args.repo_name,
        branch=args.branch,
        aes_key=aes_key,
    )

    main_data = json.loads(main_path.read_text(encoding="utf-8"))
    qc_leaks_removed = sanitize_qc_leaks(repo_root, main_data)

    mtk_section = main_data.setdefault("mtk", {})
    mtk_section["brand_models"] = bm_entries

    stats = main_data.setdefault("stats", {})
    stats["mtk_brand_models"] = bm_stats["files"]
    stats["mtk_brand_model_folders"] = bm_stats["folders"]
    stats["mtk_da"] = len(mtk_section.get("da", []))
    stats["mtk_payloads"] = len(mtk_section.get("loader_payloads", []))
    stats["mtk_preloaders"] = len(mtk_section.get("preloader", []))

    main_path.write_text(
        json.dumps(main_data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    summary_line = (
        f"\n--- MtkBrandModel Indexer ---\n"
        f"MtkBrandModel -> Folders={bm_stats['folders']}, Files={bm_stats['files']}, "
        f"Breakdown={bm_stats['by_category']}\n"
        f"Skipped 0-byte/small={bm_stats['zero_skipped']}, Bad .enc={bm_stats['bad_enc']}, "
        f"Broken .link={bm_stats['broken_links']}, QC leaks stripped={qc_leaks_removed}\n"
    )
    if purge_stats:
        summary_line += f"Purged junk: {purge_stats}\n"

    if report_path.is_file():
        report_path.write_text(
            report_path.read_text(encoding="utf-8").rstrip() + "\n" + summary_line,
            encoding="utf-8",
        )

    print(summary_line.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
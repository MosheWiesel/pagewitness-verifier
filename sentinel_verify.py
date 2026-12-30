#!/usr/bin/env python3
"""PageWitness Offline Verifier — Case Pack integrity and provenance check.

Single-command offline verification of Case Pack exports.

Usage:
    python scripts/sentinel_verify.py casepack.zip \
        [--public-key <ed25519-hex>]... [--trusted-keys keys.txt] \
        [--trust-anchors tsa-ca.pem]

Without --public-key/--trusted-keys the Ed25519 signature only proves the
package is internally consistent: the signing key is read from the package
itself, so anyone can re-sign an altered package. Supply the issuing PageWitness
instance's public key to authenticate the signer. Likewise, without
--trust-anchors the RFC3161 token signatures are verified against the TSA
certificate embedded in the token, but that certificate is not anchored.

The verifier is self-contained (no PageWitness imports) and fails closed when a
required cryptographic library is missing.

Case Pack 1.2 ("evidence-tree/1" layout, see docs/CASE_PACK_FORMAT.md): each
evidence file is read only from its manifest export_path, which must be a
contained relative path under evidence/; undeclared files, duplicate paths and
inconsistent media-index / crawl-map / network-log / screenshot records fail.
Case Pack 1.3 adds structural checks of the WARC network archive (every
record's WARC-Block-Digest / WARC-Payload-Digest recomputed), HAR, MHTML, PDF
and page-metadata files. Older packs keep the legacy media/ rules.

Case Pack 1.6 may carry derived files under derived/ (content review:
segments, assistive assessments, reviewer decisions; post records: the posts
the captured pages state, each naming the evidence file it was read from;
media text: machine transcripts of media files and text read from images, each
naming the media file it was made from by SHA-256, never the original words;
claims: AI-read statements, each with its exact quote and the evidence file it came from),
declared in the manifest's derived_files apart from evidence_items. They are listed as
"derived, not evidence" and checked for information only: they are never
counted as evidence, cannot stand in for an evidence file, and nothing they
say changes the result of an evidence check. Like every file they are covered
by the package signature.

Time stamps are added after signing, so the signature does not cover timestamps.json or
timestamp_tokens/: a file there that timestamps.json does not list fails the pack.

Case Pack 1.7 states on every evidence item how it was captured (capture_method; for a server
capture also same_page_load). "Capture Provenance" warns when a 1.7 pack leaves that out and
fails when it contradicts the pack's own capture record; older packs pass as before.

"Time Evidence", shown for a pack that verified, says per pack which time-stamp authorities
stamped what, naming each from the certificate that signed its token (timestamps.json is not
signed); a nested pack of a case pack is also covered by the case manifest's stamps.

"Provenance Record" says whether the manifest has a provenance block and its schema; schema 2
(addresses, recipe, build, server clock check, egress) must agree with the rest of the manifest,
and a clock offset the pack flags beyond its threshold is a warning. Packs without it pass.

Key lifecycle: in --trusted-keys a line may read "<hex> retired" or "<hex> compromised <UTC
moment>" (or give --compromised-key <hex>@<UTC moment>). A pack signed by a compromised key
passes only when an RFC 3161 stamp over its signed contents, chaining to --trust-anchors, is older
than that moment ("Signing Key Status"); otherwise it fails KEY_COMPROMISED. The same holds for a
public audit checkpoint signed by such a key: its own stamp must be older.

--receipt checks a signed data receipt (the issuer's answer for one receipt, saved as JSON): its
signature and, once published, its inclusion path to a signed, timestamped public checkpoint.

Running it without the repository: see docs/VERIFIER.md and scripts/verify_clean_env.sh.

A pack that was unzipped and zipped again (a Mac does it with one click) is read from inside its
single top folder, without the files a Mac adds (.DS_Store and ._ files, told by name and by their
first bytes). Every check still runs on all the rest, and "Packed Again (information)" says so:
only a SHA-256 of the ZIP file itself is lost. Packs inside a case pack are read as they are.

Every failure also has a named status, printed as "Status: <NAME>" (docs/VERIFIER.md, "Failure
statuses"): TAMPERED_FILE, MANIFEST_EDITED, MISSING_FILE, EXTRA_FILE, WRONG_KEY, KEY_COMPROMISED,
MISSING_TIMESTAMP, BAD_TSA_CHAIN, AUDIT_CHAIN_BROKEN, ... With --status-exit-codes the process
exits with that status's own code (10-29) instead of the codes below.

Exit codes:
    0 = All checks passed
    1 = Generic failure (bad ZIP, missing files)
    2 = Tamper detected (hash mismatch, bad signature, untrusted signer, undeclared file)
    3 = Audit chain gap or sequence violation
    4 = RFC3161 timestamp invalid
    6 = Signer unknown: no trusted key was given to compare the signature with
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath


# ── ANSI Colors ──
class C:
    OK = "\033[92m"
    FAIL = "\033[91m"
    WARN = "\033[93m"
    INFO = "\033[94m"
    BOLD = "\033[1m"
    END = "\033[0m"


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""
    exit_code: int = 0  # 0=pass, 1=generic, 2=tamper, 3=chain, 4=tsa
    warning: bool = False  # passed, but with a limitation the reader must know about
    facts: dict = field(default_factory=dict)  # what a later summary needs (never printed)
    status: str = ""  # the named failure status (STATUS_CODES); inferred when left empty


# ── Named failure statuses (docs/VERIFIER.md, "Failure statuses") ──
# Every failed check has one. The pack's status is the first in this order among its failures:
# the most specific cause first, so a changed evidence file reads TAMPERED_FILE even though the
# signature over the pack fails with it. With --status-exit-codes the process exits with the
# status's own code; by default it keeps the codes 1-6 above.
STATUS_CODES = {
    "OK": 0,
    "ARCHIVE_INVALID": 10,       # not a readable ZIP, a corrupt entry, an unsafe path
    "MANIFEST_EDITED": 11,       # manifest.json changed after signing (its own hash differs)
    "MISSING_FILE": 12,          # a declared or required file is not in the pack
    "EXTRA_FILE": 13,            # a file the manifest does not declare
    "TAMPERED_FILE": 14,         # a file's SHA-256 differs from the manifest's
    "AUDIT_CHAIN_BROKEN": 15,    # an audit entry changed, removed, reordered, or unbound
    "WORM_PROOF_INVALID": 16,    # the storage lock proof is missing or contradicts the pack
    "SIGNED_CONTENT_CHANGED": 17,  # the signed payload changed; the manifest's own hash still holds
    "BAD_SIGNATURE": 18,         # the Ed25519 signature does not verify, or is malformed
    "UNSIGNED": 19,              # no signature
    "WRONG_KEY": 20,             # a valid signature by a key that is not one of the pinned keys
    "KEY_COMPROMISED": 21,       # signed by a key reported compromised, with no older time stamp
    "MISSING_TIMESTAMP": 22,     # no RFC 3161 token (or its file) where one is required
    "BAD_TSA_CHAIN": 23,         # a token whose authority does not chain to the trust anchors
    "BAD_TIMESTAMP": 24,         # a token that does not verify or is bound to other data
    "PROVENANCE_INVALID": 25,    # the provenance block contradicts the pack
    "CONTENT_INCONSISTENT": 26,  # the pack's records contradict each other
    "FORMAT_INVALID": 27,        # an unsupported or inconsistent package format
    "SIGNER_UNKNOWN": 28,        # consistent, but no trusted key was given to compare with
    "ERROR": 29,                 # anything else (unreadable input, a missing library)
}
STATUS_PRIORITY = [name for name in STATUS_CODES if name != "OK"]


def _detail_status(name: str, detail: str) -> str | None:
    text = detail or ""
    lower = text.lower()
    if name in ("ZIP Integrity", "ZIP Safe Extraction"):
        return "ARCHIVE_INVALID"
    if name == "Required Files" or "package file missing" in text:
        return "MISSING_FILE"
    if name == "Package Format":
        return "FORMAT_INVALID"
    if name in ("Manifest Hashes", "Case Manifest"):
        if "evidence file missing" in text or "package file missing" in text:
            return "MISSING_FILE"
        if "is not declared in the manifest" in text or "Files not declared" in text:
            return "EXTRA_FILE"
        if "got=" in text or "hash or size mismatch" in text:
            return "TAMPERED_FILE"
        if "Unsupported case package format" in text:
            return "FORMAT_INVALID"
        return "CONTENT_INCONSISTENT"
    if name == "Ed25519 Signature":
        if "No signature in manifest" in text:
            return "UNSIGNED"
        if "UNTRUSTED SIGNER" in text:
            return "WRONG_KEY"
        if "SIGNER UNKNOWN" in text:
            return "SIGNER_UNKNOWN"
        if "payload_hash mismatch" in text:
            return "SIGNED_CONTENT_CHANGED"
        if "required to verify" in text or "Cannot read manifest" in text:
            return "ERROR"
        return "BAD_SIGNATURE"
    if name == "Signing Key Status":
        return "KEY_COMPROMISED"
    if name in ("Audit Chain", "Public Audit Checkpoints", "Bitcoin Proofs", "Checkpoint Log"):
        # A package the verifier lacks (cryptography) says nothing about the pack's chain.
        return "ERROR" if "no module named" in lower else "AUDIT_CHAIN_BROKEN"
    if name == "RFC3161 Timestamps":
        if "required to verify" in text or "Cannot load trust anchors" in text:
            return "ERROR"
        if "does not chain to a supplied trust anchor" in text:
            return "BAD_TSA_CHAIN"
        if "No RFC3161 timestamp tokens" in text or "token file missing" in text \
                or "No timestamp is bound" in text:
            return "MISSING_TIMESTAMP"
        if "timestamp_tokens/ that timestamps.json does not list" in text:
            return "EXTRA_FILE"
        return "BAD_TIMESTAMP"
    if name == "WORM Proof":
        return "WORM_PROOF_INVALID"
    if name == "Provenance Record":
        return "PROVENANCE_INVALID"
    if name == "Capture Provenance":
        return "PROVENANCE_INVALID"
    if "cannot read" in lower:
        return "ERROR"
    return None


def failure_status(check: CheckResult) -> str:
    """The named status of one check: OK when it passed."""
    if check.passed:
        return "OK"
    if check.status in STATUS_CODES:
        return check.status
    status = _detail_status(check.name, check.detail)
    if status:
        return status
    if check.exit_code == 2:
        return "CONTENT_INCONSISTENT"
    if check.exit_code == 3:
        return "AUDIT_CHAIN_BROKEN"
    if check.exit_code == 4:
        return "BAD_TIMESTAMP"
    if check.exit_code == 6:
        return "SIGNER_UNKNOWN"
    return "ERROR"


@dataclass
class VerificationReport:
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def all_passed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def worst_exit_code(self) -> int:
        codes = [c.exit_code for c in self.checks if not c.passed]
        return max(codes) if codes else 0

    @property
    def statuses(self) -> list[str]:
        """Every failure status found, in STATUS_PRIORITY order (empty when all passed)."""
        found = {failure_status(c) for c in self.checks if not c.passed}
        return [name for name in STATUS_PRIORITY if name in found]

    @property
    def status(self) -> str:
        statuses = self.statuses
        return statuses[0] if statuses else "OK"

    def exit_code(self, status_codes: bool = False) -> int:
        return STATUS_CODES[self.status] if status_codes else self.worst_exit_code

    def print_report(self):
        print(f"\n{C.BOLD}{'='*60}{C.END}")
        print(f"{C.BOLD}  PageWitness Case Pack — Verification Report{C.END}")
        print(f"{'='*60}\n")

        for check in self.checks:
            icon = f"{C.OK}✅{C.END}" if check.passed else f"{C.FAIL}❌{C.END}"
            suffix = f" {C.WARN}(warning){C.END}" if check.passed and check.warning else ""
            print(f"  {icon} {check.name}{suffix}")
            if check.detail:
                # Indent detail lines
                for line in check.detail.split("\n"):
                    print(f"       {line}")

        print(f"\n{'='*60}")
        if self.all_passed and any(c.warning for c in self.checks):
            print(f"  {C.OK}{C.BOLD}ALL CHECKS PASSED{C.END} {C.WARN}WITH WARNINGS{C.END}")
            for check in self.checks:
                if check.warning:
                    print(f"  {C.WARN}- {check.name}: see details above{C.END}")
        elif self.all_passed:
            print(f"  {C.OK}{C.BOLD}ALL CHECKS PASSED{C.END}")
        else:
            failed = [c for c in self.checks if not c.passed]
            print(f"  {C.FAIL}{C.BOLD}{len(failed)} CHECK(S) FAILED{C.END}")
        statuses = self.statuses
        also = f" (also: {', '.join(statuses[1:])})" if len(statuses) > 1 else ""
        print(f"  Status: {self.status}{also}")
        print(f"{'='*60}\n")


# What a Mac adds when it packs a folder: the name, and the first bytes such a file always has.
# Anything else under these names is an undeclared file like any other.
_DS_STORE_MAGIC = b"\x00\x00\x00\x01Bud1"
_APPLE_DOUBLE_MAGIC = b"\x00\x05\x16\x07"
_AS_IS = ("", frozenset())


def _is_system_leftover(archive: zipfile.ZipFile, entry: zipfile.ZipInfo) -> bool:
    if "\\" in entry.filename:
        return False
    if entry.is_dir():
        return entry.filename.startswith("__MACOSX/")
    name = entry.filename.rsplit("/", 1)[-1]
    magic = (_DS_STORE_MAGIC if name == ".DS_Store"
             else _APPLE_DOUBLE_MAGIC if name.startswith("._") else None)
    if magic is None:
        return False
    with archive.open(entry) as handle:
        return handle.read(len(magic)) == magic


def repacked_layout(zip_path: str) -> tuple[str, frozenset[str]]:
    """How a pack that was unzipped and zipped again differs from the issued file: the one top
    folder everything sits in ("" when there is none) and the system files a Mac added."""
    try:
        with zipfile.ZipFile(zip_path) as archive:
            entries = archive.infolist()
            leftovers = frozenset(e.filename for e in entries if _is_system_leftover(archive, e))
        names = [e.filename for e in entries if e.filename not in leftovers]
        top = names[0].split("/")[0] + "/" if names else ""
        plain = all(
            name.startswith(top) and "\\" not in name
            and not {"", ".", ".."} & set(name.removesuffix("/").split("/"))
            for name in names
        )
        return (top if plain and f"{top}manifest.json" in names else ""), leftovers
    except Exception:  # unreadable or encrypted: the archive checks say what is wrong
        return _AS_IS


def packed_again_info(report: "VerificationReport", top: str, leftovers: frozenset[str]) -> CheckResult:
    """Information, not a check: this ZIP is not the file that was issued."""
    unchanged = report.all_passed and any(
        c.name == "Ed25519 Signature" and not c.warning for c in report.checks)
    how = [f"Read from inside the folder {top[:-1]!r}"] if top else []
    files = sum(not name.endswith("/") for name in leftovers)
    if files:
        how.append(f"Left out {files} system file(s) that a Mac adds (.DS_Store, ._*)")
    return CheckResult("Packed Again (information)", True, "\n".join([
        "This ZIP was opened and packed again"
        + ("; its contents are unchanged." if unchanged else "."),
        *how,
        "A SHA-256 given for the ZIP file itself was not checked and fits only the original file: "
        "to compare it, ask for that file.",
    ]))


def safe_extract_archive(
    archive: zipfile.ZipFile,
    destination: str,
    *,
    layout: tuple[str, frozenset[str]] = _AS_IS,
    max_files: int = 5000,
    max_uncompressed_bytes: int = 500 * 1024 * 1024,
    max_ratio: int = 200,
) -> None:
    """Extract a bounded archive without traversal, links, or ZIP bombs."""
    top, leftovers = layout
    entries = archive.infolist()
    if len(entries) > max_files:
        raise ValueError("ZIP contains too many entries")
    destination_path = Path(destination).resolve()
    total_size = 0
    seen = set()
    for entry in entries:
        normalized = entry.filename.replace("\\", "/")
        path = PurePosixPath(normalized)
        if not normalized or normalized.startswith("/") or path.is_absolute() or ".." in path.parts:
            raise ValueError("ZIP contains an unsafe path")
        # Names that differ only in case or Unicode form are one file on a Mac or on Windows: the
        # second would overwrite the first, and only the second would be checked.
        canonical = unicodedata.normalize("NFC", path.as_posix()).casefold()
        if canonical in seen:
            raise ValueError("ZIP contains duplicate paths")
        seen.add(canonical)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise ValueError("ZIP symbolic links are not allowed")
        if entry.flag_bits & 0x1:
            raise ValueError("Encrypted ZIP entries are not supported")
        total_size += entry.file_size
        if total_size > max_uncompressed_bytes:
            raise ValueError("ZIP expands beyond the allowed size")
        if entry.file_size > 1024 * 1024 and entry.file_size / max(1, entry.compress_size) > max_ratio:
            raise ValueError("ZIP compression ratio exceeds the safety limit")
        if entry.filename in leftovers:
            continue
        if top:
            path = PurePosixPath(*path.parts[1:])
        target = (destination_path / Path(*path.parts)).resolve()
        if target != destination_path and destination_path not in target.parents:
            raise ValueError("ZIP contains an unsafe path")
        if entry.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(entry, "r") as source, target.open("wb") as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)


def check_zip_integrity(zip_path: str) -> CheckResult:
    """Verify ZIP can be opened and is not corrupt."""
    try:
        with zipfile.ZipFile(zip_path, 'r') as zf:
            bad = zf.testzip()
            if bad:
                return CheckResult(
                    "ZIP Integrity", False,
                    f"Corrupt entry: {bad}", exit_code=2
                )
            names = zf.namelist()
            return CheckResult(
                "ZIP Integrity", True,
                f"{len(names)} entries"
            )
    except (zipfile.BadZipFile, Exception) as e:
        return CheckResult("ZIP Integrity", False, str(e), exit_code=1)


def check_required_files(extract_dir: str) -> CheckResult:
    """Check that required files exist in the archive."""
    required = ["manifest.json", "audit_chain.json"]
    missing = [f for f in required if not os.path.exists(os.path.join(extract_dir, f))]
    if missing:
        return CheckResult(
            "Required Files", False,
            f"Missing: {', '.join(missing)}", exit_code=1
        )
    return CheckResult("Required Files", True, "manifest.json, audit_chain.json present")


def check_package_format(extract_dir: str) -> CheckResult:
    """Validate explicit (>=1.1) package metadata while accepting legacy v1.0 packages."""
    manifest_path = os.path.join(extract_dir, "manifest.json")
    metadata_path = os.path.join(extract_dir, "package_metadata.json")
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except Exception as exc:
        return CheckResult("Package Format", False, f"Cannot read manifest: {exc}", exit_code=1)
    version = str(
        manifest.get("package_format_version")
        or manifest.get("manifest_version")
        or "1.0"
    )
    if not version.startswith("1."):
        return CheckResult(
            "Package Format",
            False,
            f"Unsupported package format version: {version}",
            exit_code=1,
        )
    if not os.path.exists(metadata_path):
        return CheckResult(
            "Package Format",
            True,
            f"Legacy PageWitness package format {version}; package_metadata.json was introduced in 1.1",
        )
    try:
        with open(metadata_path, encoding="utf-8") as handle:
            metadata = json.load(handle)
    except Exception as exc:
        return CheckResult(
            "Package Format", False, f"Cannot read package metadata: {exc}", exit_code=1
        )
    if metadata.get("package_format") != "sentinel-case-pack":
        return CheckResult(
            "Package Format", False, "Unexpected package format identifier", exit_code=2
        )
    if str(metadata.get("package_format_version")) != version:
        return CheckResult(
            "Package Format", False, "Package format version mismatch", exit_code=2
        )
    if metadata.get("event_id") != manifest.get("event_id"):
        return CheckResult(
            "Package Format", False, "Package event identifier mismatch", exit_code=2
        )
    layout = manifest.get("evidence_layout")
    if layout is not None and layout not in SUPPORTED_EVIDENCE_LAYOUTS:
        return CheckResult(
            "Package Format", False, f"Unsupported evidence layout: {layout}", exit_code=1
        )
    if "evidence_layout" in metadata and metadata.get("evidence_layout") != layout:
        return CheckResult(
            "Package Format", False, "Package evidence layout mismatch", exit_code=2
        )
    detail = f"sentinel-case-pack/{version}"
    if layout:
        detail += f" ({layout})"
    return CheckResult("Package Format", True, detail)


def _load_json(path: str):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _load_manifest(extract_dir: str) -> dict:
    return _load_json(os.path.join(extract_dir, "manifest.json"))


def _load_package_metadata(extract_dir: str) -> dict:
    path = os.path.join(extract_dir, "package_metadata.json")
    if not os.path.exists(path):
        return {}
    try:
        data = _load_json(path)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _expects_evidence_file(item: dict) -> bool:
    """Items that failed capture or were never stored have no file to verify."""
    return str(item.get("state") or "").upper() != "FAILED" and bool(item.get("storage_path", True))


SUPPORTED_EVIDENCE_LAYOUTS = {"evidence-tree/1"}
# Top-level files a Case Pack may contain besides the evidence tree.
PACKAGE_FILES = {
    "manifest.json", "audit_chain.json", "package_metadata.json", "worm_proof.json",
    "report.pdf", "custody_report.pdf", "timestamps.json",
    "declarations/declaration_en.txt", "declarations/tazhir_he.txt",
}


def _uses_evidence_tree(manifest: dict) -> bool:
    """Case Pack 1.2 tree layout: declared, or implied by any export_path (no mixing)."""
    if manifest.get("evidence_layout") is not None:
        return True
    return any(
        isinstance(item, dict) and item.get("export_path")
        for item in manifest.get("evidence_items") or []
    )


def resolve_export_path(extract_dir: str, export_path) -> str:
    """Resolve a manifest export_path to a regular file inside evidence/.

    Rejects anything that is not a plain relative POSIX path below evidence/
    (absolute paths, '..', '.', empty segments, backslashes, drive letters,
    NUL) and anything that resolves - including via links - outside the
    extraction directory. Raises ValueError with the reason.
    """
    if not isinstance(export_path, str) or not export_path or len(export_path) > 512:
        raise ValueError("invalid export_path")
    if any(ch in export_path for ch in ("\\", "\x00", ":")):
        raise ValueError("unsafe export_path")
    segments = export_path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise ValueError("unsafe export_path")
    path = PurePosixPath(export_path)
    if path.is_absolute() or len(path.parts) < 2 or path.parts[0] != "evidence":
        raise ValueError("export_path outside evidence/")
    base = Path(extract_dir).resolve()
    unresolved = base.joinpath(*path.parts)
    target = unresolved.resolve()
    if base not in target.parents:
        raise ValueError("export_path escapes the package")
    if unresolved.is_symlink() or not target.is_file():
        raise ValueError("evidence file missing")
    return str(target)


def _sha256_file(path: str) -> str:
    sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(8192 * 1024):
            sha256.update(chunk)
    return sha256.hexdigest()


def _unreferenced_files(extract_dir: str, referenced: set[str]) -> list[str]:
    extra = []
    for root, _dirs, files in os.walk(extract_dir):
        for filename in files:
            arcname = os.path.relpath(os.path.join(root, filename), extract_dir).replace(os.sep, "/")
            if arcname in PACKAGE_FILES or arcname.startswith("timestamp_tokens/"):
                continue
            if arcname not in referenced:
                extra.append(arcname)
    return sorted(extra)


def check_manifest_hashes(extract_dir: str) -> CheckResult:
    """Verify SHA-256 of each evidence file against manifest.

    Fails closed: an evidence item without a hash, or a file missing from media/
    while the package declares evidence files as included, is a failure.
    """
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult("Manifest Hashes", False, f"Cannot read manifest: {e}", exit_code=1)

    evidence_items = manifest.get("evidence_items", [])
    if not evidence_items:
        return CheckResult("Manifest Hashes", True, "No evidence items to verify")

    metadata = _load_package_metadata(extract_dir)
    if _uses_evidence_tree(manifest):
        return _check_tree_hashes(extract_dir, manifest, evidence_items, metadata)
    media_dir = os.path.join(extract_dir, "media")
    media_files = sorted(os.listdir(media_dir)) if os.path.isdir(media_dir) else []
    declared = metadata.get("evidence_files_included")
    # Legacy packages (< 1.2) do not declare inclusion; infer it from media/.
    files_included = bool(media_files) if declared is None else bool(declared)

    mismatches = []
    missing = []
    verified = 0
    skipped_failed = 0

    for item in evidence_items:
        item_id = str(item.get("id", "unknown"))
        if not _expects_evidence_file(item):
            skipped_failed += 1
            continue
        expected_hash = item.get("file_hash_sha256")
        if not expected_hash:
            mismatches.append(f"{item_id}: evidence item has no SHA-256 hash")
            continue
        if not files_included:
            continue

        candidates = [name for name in media_files if name == item_id or name.startswith(item_id + ".")]
        if not candidates:
            missing.append(f"{item_id}: evidence file missing from media/")
            continue

        sha256 = hashlib.sha256()
        with open(os.path.join(media_dir, candidates[0]), "rb") as f:
            while chunk := f.read(8192 * 1024):
                sha256.update(chunk)
        actual = sha256.hexdigest()

        if actual != expected_hash:
            mismatches.append(f"{item_id}: expected={expected_hash[:16]}... got={actual[:16]}...")
        else:
            verified += 1

    problems = mismatches + missing
    if problems:
        return CheckResult(
            "Manifest Hashes", False,
            f"{len(problems)} problem(s):\n" + "\n".join(problems),
            exit_code=2
        )
    if not files_included:
        return CheckResult(
            "Manifest Hashes", True,
            "WARNING: evidence files are not included in this package; "
            "only metadata hashes are present and file contents were not verified",
            warning=True,
        )
    detail = f"{verified} file(s) verified"
    if skipped_failed:
        detail += f", {skipped_failed} failed-capture item(s) without files"
    return CheckResult("Manifest Hashes", True, detail)


DERIVED_PREFIX = "derived/"
_DERIVED_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _derived_path_ok(path) -> bool:
    """A plain file name directly under derived/ (no sub-folders, links or '..')."""
    if not isinstance(path, str) or not path.startswith(DERIVED_PREFIX) or len(path) > 160:
        return False
    name = path[len(DERIVED_PREFIX):]
    return bool(name) and name[0] not in "._-" and set(name) <= _DERIVED_NAME_CHARS


def _declared_derived_paths(manifest: dict) -> set[str]:
    """Paths the manifest declares as derived files; anything else is not exempted."""
    declared = manifest.get("derived_files")
    if not isinstance(declared, list):
        return set()
    return {
        item["path"] for item in declared
        if isinstance(item, dict) and _derived_path_ok(item.get("path"))
    }


def _check_tree_hashes(extract_dir: str, manifest: dict, evidence_items: list, metadata: dict) -> CheckResult:
    """Case Pack 1.2: every stored item at its exact, contained export_path."""
    declared = metadata.get("evidence_files_included")
    files_included = True if declared is None else bool(declared)
    problems: list[str] = []
    referenced: set[str] = set()
    verified = 0
    skipped_failed = 0
    for item in evidence_items:
        item_id = str(item.get("id", "unknown"))
        if not _expects_evidence_file(item):
            skipped_failed += 1
            continue
        expected_hash = item.get("file_hash_sha256")
        if not expected_hash:
            problems.append(f"{item_id}: evidence item has no SHA-256 hash")
            continue
        export_path = item.get("export_path")
        if not export_path:
            problems.append(f"{item_id}: evidence item has no export_path")
            continue
        if export_path in referenced:
            problems.append(f"{item_id}: export_path {export_path} is declared twice")
            continue
        referenced.add(export_path)
        if not files_included:
            continue
        try:
            path = resolve_export_path(extract_dir, export_path)
        except ValueError as exc:
            problems.append(f"{item_id}: {exc} ({str(export_path)[:120]})")
            continue
        actual = _sha256_file(path)
        if actual != expected_hash:
            problems.append(f"{item_id}: expected={expected_hash[:16]}... got={actual[:16]}...")
        else:
            verified += 1
    if files_included:
        # Declared derived files are listed by their own check; they are not evidence.
        exempt = referenced | _declared_derived_paths(manifest)
        for extra in _unreferenced_files(extract_dir, exempt):
            problems.append(f"{extra}: file is not declared in the manifest")
    if problems:
        return CheckResult(
            "Manifest Hashes", False,
            f"{len(problems)} problem(s):\n" + "\n".join(problems[:50]),
            exit_code=2,
        )
    if not files_included:
        return CheckResult(
            "Manifest Hashes", True,
            "WARNING: evidence files are not included in this package; "
            "only metadata hashes are present and file contents were not verified",
            warning=True,
        )
    detail = f"{verified} file(s) verified at their declared export paths"
    if skipped_failed:
        detail += f", {skipped_failed} failed-capture item(s) without files"
    return CheckResult("Manifest Hashes", True, detail)


def _png_dimensions(data: bytes):
    if len(data) < 24 or not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        return None
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


def _jpeg_dimensions(data: bytes):
    """Width and height from a JPEG's frame header: a phone's screenshot may be a JPEG."""
    at = 2
    while data.startswith(b"\xff\xd8\xff") and at + 9 < len(data) and data[at] == 0xFF:
        marker = data[at + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            at += 2
            continue
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            return int.from_bytes(data[at + 7:at + 9], "big"), int.from_bytes(data[at + 5:at + 7], "big")
        at += 2 + int.from_bytes(data[at + 2:at + 4], "big")
    return None


INDEX_TYPES = {"MEDIA_INDEX", "CRAWL_MAP", "SCREENSHOT", "HTTP_TRANSACTION_JSON"}
MEDIA_TYPES = {"IMAGE", "VIDEO", "AUDIO", "DOCUMENT"}


def check_capture_indexes(extract_dir: str) -> CheckResult:
    """Case Pack 1.2: media index, crawl map, network log and screenshots are
    well-formed and every evidence reference in them matches the manifest."""
    name = "Capture Indexes"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    items = [i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)]
    special = [i for i in items if i.get("type") in INDEX_TYPES and _expects_evidence_file(i)]
    if not special:
        return CheckResult(name, True, "No full-capture indexes in this package")
    if not _uses_evidence_tree(manifest):
        return CheckResult(
            name, False, "Full-capture artifacts require the evidence-tree layout", exit_code=2
        )
    metadata = _load_package_metadata(extract_dir)
    if metadata.get("evidence_files_included") is False:
        return CheckResult(
            name, True,
            "WARNING: evidence files are not included; indexes were not verified",
            warning=True,
        )
    by_id = {str(i.get("id")): i for i in items}
    problems: list[str] = []
    indexed_media: set[str] = set()
    counts = {"MEDIA_INDEX": 0, "CRAWL_MAP": 0, "SCREENSHOT": 0, "HTTP_TRANSACTION_JSON": 0}

    def ref_ok(label: str, evidence_id, sha256=None) -> None:
        ref = by_id.get(str(evidence_id))
        if ref is None:
            problems.append(f"{label}: references unknown evidence {str(evidence_id)[:40]}")
        elif sha256 and ref.get("file_hash_sha256") != sha256:
            problems.append(f"{label}: hash for {evidence_id} differs from the manifest")

    for item in special:
        item_id = str(item.get("id"))
        kind = item.get("type")
        try:
            path = resolve_export_path(extract_dir, item.get("export_path"))
        except ValueError as exc:
            problems.append(f"{item_id}: {exc}")
            continue
        if os.path.getsize(path) > 64 * 1024 * 1024:
            problems.append(f"{item_id}: index file too large to verify")
            continue
        with open(path, "rb") as handle:
            data = handle.read()
        counts[kind] += 1
        if kind == "SCREENSHOT":
            # The format the signed manifest names, and no other.
            jpeg = item.get("mime_type_detected") == "image/jpeg"
            dims = (_jpeg_dimensions if jpeg else _png_dimensions)(data)
            meta = item.get("capture_metadata") or {}
            if dims is None:
                problems.append(f"{item_id}: screenshot is not a {'JPEG' if jpeg else 'PNG'} image")
            elif meta.get("width") is not None and (meta.get("width"), meta.get("height")) != dims:
                problems.append(f"{item_id}: screenshot dimensions differ from capture metadata")
            continue
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            problems.append(f"{item_id}: {kind} is not valid JSON ({exc})")
            continue
        if not isinstance(document, dict):
            problems.append(f"{item_id}: {kind} must be a JSON object")
            continue
        if kind == "MEDIA_INDEX":
            entries = document.get("items")
            if not isinstance(entries, list):
                problems.append(f"{item_id}: media index has no items list")
                continue
            for position, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    problems.append(f"{item_id}: media index entry {position} is not an object")
                    continue
                evidence_id = entry.get("evidence_id")
                if entry.get("status") == "captured" and not evidence_id:
                    problems.append(f"{item_id}: captured media entry {position} has no evidence_id")
                if evidence_id:
                    if not entry.get("sha256"):
                        problems.append(f"{item_id}: media entry {position} has no sha256")
                    ref_ok(f"media index entry {position}", evidence_id, entry.get("sha256"))
                    indexed_media.add(str(evidence_id))
        elif kind == "CRAWL_MAP":
            pages = document.get("pages")
            if not isinstance(pages, list) or not pages:
                problems.append(f"{item_id}: crawl map has no pages")
                continue
            for position, page in enumerate(pages):
                for evidence_id in (page.get("evidence_ids") or []) if isinstance(page, dict) else []:
                    ref_ok(f"crawl map page {position}", evidence_id)
            # Older posts of a feed (optional, sentinel-feed-history/1): each page kept names
            # its evidence files and their SHA-256.
            history = document.get("history")
            if history is not None and not isinstance(history, dict):
                problems.append(f"{item_id}: crawl map history must be an object")
                continue
            # Public comments of posts (optional, sentinel-feed-comments/1): the same, for each
            # comments page kept.
            comments = document.get("comments")
            if comments is not None and not isinstance(comments, dict):
                problems.append(f"{item_id}: crawl map comments must be an object")
                continue
            for part, section in (("older-posts", history), ("comments", comments)):
                for position, page in enumerate((section or {}).get("pages") or []):
                    if not isinstance(page, dict) or page.get("status") != "captured":
                        continue
                    files = page.get("files")
                    if not isinstance(files, list) or not files:
                        problems.append(f"{item_id}: {part} page {position} names no evidence")
                        continue
                    for entry in files:
                        label = f"{part} page {position}"
                        if not isinstance(entry, dict) or not entry.get("sha256"):
                            problems.append(f"{item_id}: {label} file has no sha256")
                            continue
                        ref_ok(label, entry.get("evidence_id"), entry["sha256"])
        elif kind == "HTTP_TRANSACTION_JSON":
            for position, txn in enumerate(document.get("asset_downloads") or []):
                if isinstance(txn, dict) and txn.get("evidence_id"):
                    ref_ok(
                        f"network log download {position}",
                        txn["evidence_id"],
                        txn.get("response_body_sha256"),
                    )
    if counts["MEDIA_INDEX"]:
        for item in items:
            if (
                item.get("type") in MEDIA_TYPES
                and (item.get("capture_metadata") or {}).get("relation")
                and str(item.get("id")) not in indexed_media
            ):
                problems.append(f"{item.get('id')}: captured media item missing from media index")
    if problems:
        return CheckResult(
            name, False, f"{len(problems)} problem(s):\n" + "\n".join(problems[:50]), exit_code=2
        )
    return CheckResult(
        name, True,
        f"{counts['MEDIA_INDEX']} media index, {counts['CRAWL_MAP']} crawl map, "
        f"{counts['HTTP_TRANSACTION_JSON']} network log, {counts['SCREENSHOT']} screenshot(s) "
        "consistent with the manifest",
    )


ARCHIVE_TYPES = {"WARC_ARCHIVE", "HAR_ARCHIVE", "MHTML_SNAPSHOT", "PAGE_PDF", "PAGE_METADATA"}
WARC_MAX_RECORD_BYTES = 512 * 1024 * 1024
WARC_MAX_RECORDS = 200_000
JSON_ARTIFACT_MAX_BYTES = 256 * 1024 * 1024


def _iter_gzip_members(path: str):
    """Yield the decompressed bytes of each gzip member (one WARC record each).

    Decompression is bounded per member, so a crafted archive cannot expand
    without limit in memory.
    """
    chunk_size = 1024 * 1024
    with open(path, "rb") as handle:
        buffer = b""
        while True:
            if not buffer:
                buffer = handle.read(chunk_size)
                if not buffer:
                    return
            decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)
            output = bytearray()
            while True:
                output += decompressor.decompress(buffer, WARC_MAX_RECORD_BYTES + 1 - len(output))
                if len(output) > WARC_MAX_RECORD_BYTES:
                    raise ValueError("WARC record larger than the verifier limit")
                if decompressor.eof:
                    buffer = decompressor.unused_data
                    break
                buffer = decompressor.unconsumed_tail
                if not buffer:
                    buffer = handle.read(chunk_size)
                    if not buffer:
                        raise ValueError("truncated gzip member")
            yield bytes(output)


def check_evidence_against_audit(extract_dir: str) -> CheckResult:
    """Each file must have the hash the audit log recorded when it was captured.

    The audit log is timestamped soon after capture and the manifest is written at
    export, so a file swapped between the two contradicts the log.
    """
    name = "Evidence vs Audit Log"
    try:
        manifest = _load_manifest(extract_dir)
        chain = _load_json(os.path.join(extract_dir, "audit_chain.json"))
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest or audit chain: {e}", exit_code=1)
    entries = chain.get("entries", []) if isinstance(chain, dict) else []
    logged: dict[str, str] = {}
    for entry in entries:
        full = (entry.get("full_entry") or entry) if isinstance(entry, dict) else {}
        details = full.get("details")
        if isinstance(details, dict) and details.get("evidence_id") and details.get("sha256"):
            logged[str(details["evidence_id"])] = str(details["sha256"]).lower()
    items = [i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)]
    stored = [i for i in items if _expects_evidence_file(i) and i.get("file_hash_sha256")]
    changed = [
        str(i.get("id"))[:12]
        for i in stored
        if str(i.get("id")) in logged
        and logged[str(i.get("id"))] != str(i.get("file_hash_sha256")).lower()
    ]
    if changed:
        return CheckResult(
            name, False,
            f"{len(changed)} file(s) differ from the hash in the audit log: {', '.join(changed)}",
            exit_code=2,
        )
    # Investigator statements fix the exact set of files they stand behind.
    digest = hashlib.sha256(
        "\n".join(
            sorted({str(i["file_hash_sha256"]).lower() for i in items if i.get("file_hash_sha256")})
        ).encode()
    ).hexdigest()
    for entry in entries:
        full = (entry.get("full_entry") or entry) if isinstance(entry, dict) else {}
        if full.get("action") == "INVESTIGATOR_ATTESTED":
            details = full.get("details") or {}
            if details.get("evidence_digest") != digest:
                return CheckResult(
                    name, False,
                    f"The files differ from what {details.get('email')} attested to",
                    exit_code=2,
                )
    missing = sum(1 for i in stored if str(i.get("id")) not in logged)
    detail = f"{len(stored) - missing} file hash(es) match the audit log"
    if missing:
        return CheckResult(
            name, True,
            f"{detail}\nWARNING: {missing} file(s) have no hash in the audit log to compare with",
            warning=True,
        )
    return CheckResult(name, True, detail)


DERIVED_AI_FORMAT = "sentinel-derived-ai-assessments/1"


def _check_ai_assessments(extract_dir: str, data, manifest: dict) -> tuple[list[str], list[str]]:
    """(facts, problems) about a derived AI assessment file; informational only."""
    facts: list[str] = []
    problems: list[str] = []
    if not isinstance(data, dict) or data.get("format") != DERIVED_AI_FORMAT:
        return facts, ["unknown derived file format"]
    if data.get("derived") is not True or data.get("evidence") is not False:
        problems.append("the file does not label itself derived, not evidence")
    log = data.get("assessment_log") if isinstance(data.get("assessment_log"), dict) else {}
    entries = [e for e in log.get("entries") or [] if isinstance(e, dict)]
    previous = None
    broken = 0
    for entry in sorted(entries, key=lambda e: e.get("sequence_number") or 0):
        record = entry.get("record")
        if not isinstance(record, dict) or record.get("sequence_number") != entry.get("sequence_number"):
            broken += 1
            continue
        if _chain_hash(str(entry.get("prev_hash")), _canonical_json(record, frozenset())) != entry.get("entry_hash"):
            broken += 1
        elif previous is not None and entry.get("sequence_number") == previous.get("sequence_number", 0) + 1 \
                and entry.get("prev_hash") != previous.get("entry_hash"):
            broken += 1
        previous = entry
    facts.append(f"{len(entries)} assessment log entr{'y' if len(entries) == 1 else 'ies'} "
                 f"(excerpt of the organization's chain)")
    if broken:
        problems.append(f"{broken} assessment log entr{'y does' if broken == 1 else 'ies do'} not "
                        "match its hash or link")
    flagged = sum(1 for e in entries if isinstance(e.get("record"), dict)
                  and e["record"].get("max_level") not in (None, "none"))
    facts.append(f"{flagged} flagged for human review (assistive, not conclusions)")
    # Segments must still match the preserved text they were cut from.
    texts: dict[str, str] = {}
    items = {str(i.get("id")): i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)}
    all_segments = [s for s in data.get("segments") or [] if isinstance(s, dict)]
    # Segments of machine-made media text are checked against that derived text, apart.
    media_segments = [s for s in all_segments if s.get("derived_source") == "media_text"]
    segments = [s for s in all_segments if s.get("derived_source") != "media_text"]
    matched = unmatched = unchecked = misquoted = 0
    preserved: dict[str, tuple[str, str]] = {}  # segment id -> (sha256, its preserved words)
    for segment in segments:
        item = items.get(str(segment.get("evidence_item_id")))
        path = segment.get("evidence_export_path")
        if not item or item.get("type") != "TEXT_EXTRACT" or item.get("export_path") != path \
                or item.get("file_hash_sha256") != segment.get("source_sha256"):
            unchecked += 1
            continue
        if path not in texts:
            try:
                with open(resolve_export_path(extract_dir, path), "rb") as handle:
                    texts[path] = handle.read().decode("utf-8")
            except (ValueError, OSError, UnicodeDecodeError):
                texts[path] = None
        text = texts[path]
        start, end = segment.get("start"), segment.get("end")
        if text is None or not isinstance(start, int) or not isinstance(end, int) \
                or not 0 <= start < end <= len(text):
            unmatched += 1
        elif hashlib.sha256(text[start:end].encode("utf-8")).hexdigest() != segment.get("sha256"):
            unmatched += 1
        elif "text" in segment and segment.get("text") != text[start:end]:
            # The offsets and hash are right, but the words the file shows are not those words.
            misquoted += 1
        else:
            matched += 1
            preserved[str(segment.get("id"))] = (str(segment.get("sha256")), text[start:end])
    facts.append(f"{matched} of {len(segments)} segment(s) match the preserved text"
                 + (f", {unchecked} not checkable here" if unchecked else ""))
    if unmatched:
        problems.append(f"{unmatched} segment(s) do not match the preserved text")
    if misquoted:
        problems.append(f"{misquoted} segment(s) show words that differ from the preserved text")
    machine: dict[str, tuple[str, str]] = {}  # media segment id -> (sha256, the machine's words)
    if media_segments:
        media_facts, media_problems, machine = _check_media_segments(
            extract_dir, manifest, media_segments)
        facts.extend(media_facts)
        problems.extend(media_problems)
    # What an assessment cites must be the preserved words at its offsets in that segment.
    quoted = quote_ok = quote_bad = quote_unchecked = 0
    machine_quoted = machine_ok = machine_bad = 0
    for entry in entries:
        record = entry.get("record") if isinstance(entry.get("record"), dict) else {}
        named = record.get("segment") if isinstance(record.get("segment"), dict) else {}
        if str(named.get("id")) in machine:
            # A quote of machine-made text: checked against that text, and counted apart.
            words = machine[str(named.get("id"))]
            for result in record.get("results") or []:
                for span in (result.get("spans") or []) if isinstance(result, dict) else []:
                    if not isinstance(span, dict) or not span.get("text"):
                        continue
                    machine_quoted += 1
                    start, end = span.get("start"), span.get("end")
                    if named.get("sha256") == words[0] and isinstance(start, int) \
                            and isinstance(end, int) and 0 <= start < end <= len(words[1]) \
                            and words[1][start:end] == span["text"]:
                        machine_ok += 1
                    else:
                        machine_bad += 1
            continue
        source = preserved.get(str(named.get("id")))
        for result in record.get("results") or []:
            for span in (result.get("spans") or []) if isinstance(result, dict) else []:
                if not isinstance(span, dict) or not span.get("text"):
                    continue
                quoted += 1
                start, end = span.get("start"), span.get("end")
                if source is None:
                    quote_unchecked += 1
                elif named.get("sha256") == source[0] and isinstance(start, int) \
                        and isinstance(end, int) and 0 <= start < end <= len(source[1]) \
                        and source[1][start:end] == span["text"]:
                    quote_ok += 1
                else:
                    quote_bad += 1
    if quoted:
        facts.append(f"{quote_ok} of {quoted} cited quote(s) match the preserved text"
                     + (f", {quote_unchecked} not checkable here" if quote_unchecked else ""))
    if quote_bad:
        problems.append(f"{quote_bad} cited quote(s) differ from the preserved text "
                        "at their offsets")
    if machine_quoted:
        facts.append(f"{machine_ok} of {machine_quoted} cited quote(s) are from machine-made "
                     "media text and match it (a quote of a machine transcript or reading, "
                     "not of the original words)")
    if machine_bad:
        problems.append(f"{machine_bad} cited quote(s) differ from the machine-made media text "
                        "at their offsets")
    return facts, problems


def _declared_derived_json(extract_dir: str, manifest: dict, kind: str):
    """The parsed JSON of the derived file the manifest declares with this kind, or None."""
    for item in manifest.get("derived_files") or []:
        if isinstance(item, dict) and item.get("kind") == kind and _derived_path_ok(item.get("path")):
            full = Path(extract_dir, *PurePosixPath(item["path"]).parts)
            if full.is_symlink() or not full.is_file():
                return None
            try:
                return json.loads(full.read_bytes())
            except (ValueError, RecursionError, OSError):
                return None
    return None


def _check_media_segments(extract_dir: str, manifest: dict, segments: list):
    """(facts, problems, {segment id: (sha256, words)}) for segments of machine-made text."""
    data = _declared_derived_json(extract_dir, manifest, "media_text")
    entries = {}
    if isinstance(data, dict) and data.get("format") == DERIVED_MEDIA_TEXT_FORMAT:
        entries = {str(e.get("id")): e for e in data.get("entries") or [] if isinstance(e, dict)}
    matched = unmatched = unchecked = 0
    words: dict[str, tuple[str, str]] = {}
    for segment in segments:
        entry = entries.get(str(segment.get("media_text_id")))
        text = entry.get("text") if entry else None
        if not isinstance(text, str) or segment.get("source_sha256") != entry.get("text_sha256") \
                or str(segment.get("evidence_item_id")) != str(entry.get("evidence_item_id")) \
                or hashlib.sha256(text.encode("utf-8")).hexdigest() != entry.get("text_sha256"):
            unchecked += 1
            continue
        start, end = segment.get("start"), segment.get("end")
        if not isinstance(start, int) or not isinstance(end, int) \
                or not 0 <= start < end <= len(text) \
                or hashlib.sha256(text[start:end].encode("utf-8")).hexdigest() != segment.get("sha256") \
                or ("text" in segment and segment.get("text") != text[start:end]):
            unmatched += 1
            continue
        matched += 1
        words[str(segment.get("id"))] = (str(segment.get("sha256")), text[start:end])
    facts = [f"{matched} of {len(segments)} segment(s) of machine-made media text match that "
             "derived text (derived/media_text.json; not the original words)"
             + (f", {unchecked} not checkable here" if unchecked else "")]
    problems = []
    if unmatched:
        problems.append(f"{unmatched} segment(s) of machine-made media text do not match it")
    return facts, problems, words


DERIVED_MEDIA_TEXT_FORMAT = "sentinel-derived-media-text/1"
MEDIA_TEXT_EVIDENCE_TYPES = {"VIDEO", "AUDIO", "IMAGE", "SCREENSHOT"}


def _check_media_text(extract_dir: str, data, manifest: dict) -> tuple[list[str], list[str]]:
    """(facts, problems) about a derived media text file; informational only.

    Each entry must name an evidence item of this pack (a video, audio or image file) whose
    recorded SHA-256 is the entry's media_sha256 and, when the pack holds evidence files, whose
    file still has that hash; its text must match its text_sha256; and it must say it is
    machine-made. It is never evidence and never the original words.
    """
    facts: list[str] = []
    problems: list[str] = []
    if not isinstance(data, dict) or data.get("format") != DERIVED_MEDIA_TEXT_FORMAT:
        return facts, ["unknown derived file format"]
    if data.get("derived") is not True or data.get("evidence") is not False:
        problems.append("the file does not label itself derived, not evidence")
    entries = [e for e in data.get("entries") or [] if isinstance(e, dict)]
    items = {str(i.get("id")): i for i in manifest.get("evidence_items") or []
             if isinstance(i, dict)}
    file_hashes: dict[str, str | None] = {}
    named = unnamed = text_bad = unlabelled = 0
    kinds = {"transcript": 0, "image_text": 0}
    for entry in entries:
        if entry.get("kind") in kinds:
            kinds[entry["kind"]] += 1
        if not str(entry.get("label") or "").strip() or entry.get("kind") not in kinds:
            unlabelled += 1
        text = entry.get("text")
        if not isinstance(text, str) or hashlib.sha256(text.encode("utf-8")).hexdigest() \
                != entry.get("text_sha256"):
            text_bad += 1
        item = items.get(str(entry.get("evidence_item_id")))
        if not item or item.get("type") not in MEDIA_TEXT_EVIDENCE_TYPES \
                or not entry.get("media_sha256") \
                or item.get("file_hash_sha256") != entry.get("media_sha256"):
            unnamed += 1
            continue
        path = item.get("export_path")
        if path and path not in file_hashes:
            try:
                file_hashes[path] = _sha256_file(resolve_export_path(extract_dir, path))
            except (ValueError, OSError):
                file_hashes[path] = None
        if path and file_hashes.get(path) not in (None, entry.get("media_sha256")):
            unnamed += 1
        else:
            named += 1
    with_text = sum(1 for e in entries if e.get("status") == "ok" and e.get("text"))
    facts.append(f"{kinds['transcript']} machine transcript(s), {kinds['image_text']} text(s) read "
                 f"from images ({with_text} with text): machine-made, not the original words")
    facts.append(f"{named} of {len(entries)} name a media file of this pack with the same SHA-256")
    if unnamed:
        problems.append(f"{unnamed} media text entr{'y does' if unnamed == 1 else 'ies do'} not "
                        "name a media file of this pack with the same SHA-256")
    if text_bad:
        problems.append(f"{text_bad} media text entr{'y does' if text_bad == 1 else 'ies do'} not "
                        "match its text_sha256")
    if unlabelled:
        problems.append(f"{unlabelled} media text entr{'y does' if unlabelled == 1 else 'ies do'} "
                        "not say it is machine-made")
    return facts, problems


DERIVED_POSTS_FORMAT = "sentinel-derived-post-records/1"


def _check_post_records(extract_dir: str, data, manifest: dict) -> tuple[list[str], list[str]]:
    """(facts, problems) about a derived post records file; informational only.

    Each record must name an evidence item of this pack (a rendered DOM or HTML
    snapshot) whose recorded SHA-256 is the record's source_sha256 and, when the
    pack holds evidence files, whose file still has that hash.
    """
    facts: list[str] = []
    problems: list[str] = []
    if not isinstance(data, dict) or data.get("format") != DERIVED_POSTS_FORMAT:
        return facts, ["unknown derived file format"]
    if data.get("derived") is not True or data.get("evidence") is not False:
        problems.append("the file does not label itself derived, not evidence")
    records = [r for r in data.get("records") or [] if isinstance(r, dict)]
    items = {str(i.get("id")): i for i in manifest.get("evidence_items") or []
             if isinstance(i, dict)}
    file_hashes: dict[str, str | None] = {}
    matched = unmatched = 0
    for record in records:
        item = items.get(str(record.get("source_evidence_item_id")))
        if not item or item.get("type") not in {"RENDERED_DOM", "HTML_SNAPSHOT"} \
                or not record.get("source_sha256") \
                or item.get("file_hash_sha256") != record.get("source_sha256"):
            unmatched += 1
            continue
        path = item.get("export_path")
        if path and path not in file_hashes:
            try:
                file_hashes[path] = _sha256_file(resolve_export_path(extract_dir, path))
            except (ValueError, OSError):
                file_hashes[path] = None
        if path and file_hashes.get(path) not in (None, record.get("source_sha256")):
            unmatched += 1
        else:
            matched += 1
    platforms = sorted({str(r.get("platform")) for r in records if r.get("platform")})
    facts.append(f"{len(records)} post record(s)"
                 + (f" ({', '.join(platforms)[:200]})" if platforms else ""))
    older = from_comment_pages = 0
    for record in records:
        source = items.get(str(record.get("source_evidence_item_id"))) or {}
        metadata = source.get("capture_metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("history_page"), int):
            older += 1
        if isinstance(metadata, dict) and isinstance(metadata.get("comments_page"), int):
            from_comment_pages += 1
    if older:
        facts.append(f"{older} read from older-posts pages (evidence/history/)")
    # Comments name the post whose thread they are in and what they answer; both are ids of
    # records in this file when the capture kept them (a parent may be outside what was kept).
    comment_records = [r for r in records if r.get("kind") == "comment"]
    if comment_records:
        ids = {(str(r.get("platform")), str(r.get("post_id"))) for r in records}
        in_thread = sum(1 for r in comment_records
                        if (str(r.get("platform")), str(r.get("thread_post_id"))) in ids)
        answered = sum(1 for r in comment_records
                       if (str(r.get("platform")), str(r.get("parent_post_id"))) in ids)
        facts.append(f"{len(comment_records)} comment(s), {from_comment_pages} record(s) read "
                     "from comment pages (evidence/comments/); "
                     f"{in_thread} name a post of this file as their thread, "
                     f"{answered} name the post or comment they answer")
        unlinked = sum(1 for r in comment_records if not r.get("thread_post_id"))
        if unlinked:
            problems.append(f"{unlinked} comment(s) name no thread")
    facts.append(f"{matched} of {len(records)} name an evidence file of this pack "
                 "with the same SHA-256")
    if unmatched:
        problems.append(f"{unmatched} post record(s) do not name an evidence file of this pack "
                        "with the same SHA-256")
    return facts, problems


DERIVED_CLAIMS_FORMAT = "sentinel-derived-claims/1"


def _check_claims(extract_dir: str, data, manifest: dict) -> tuple[list[str], list[str]]:
    """(facts, problems) about a derived claims file; informational only.

    Every claim names a TEXT_EXTRACT evidence item of this pack with the same SHA-256, and its
    quote must be the characters ``[char_start:char_end]`` of that preserved text. The file is
    AI output about the evidence: it must say so, and it never decides a verdict.
    """
    facts: list[str] = []
    problems: list[str] = []
    if not isinstance(data, dict) or data.get("format") != DERIVED_CLAIMS_FORMAT:
        return facts, ["unknown derived file format"]
    if data.get("derived") is not True or data.get("evidence") is not False \
            or data.get("ai_derived") is not True:
        problems.append("the file does not label itself AI-derived, not evidence")
    claims = [c for c in data.get("claims") or [] if isinstance(c, dict)]
    items = {str(i.get("id")): i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)}
    texts: dict[str, str | None] = {}
    matched = unmatched = unchecked = 0
    for claim in claims:
        item = items.get(str(claim.get("evidence_item_id")))
        path = claim.get("evidence_export_path")
        if not item or item.get("type") != "TEXT_EXTRACT" or item.get("export_path") != path \
                or item.get("file_hash_sha256") != claim.get("source_sha256"):
            unchecked += 1
            continue
        if path not in texts:
            try:
                with open(resolve_export_path(extract_dir, path), "rb") as handle:
                    texts[path] = handle.read().decode("utf-8")
            except (ValueError, OSError, UnicodeDecodeError):
                texts[path] = None
        text = texts[path]
        start, end = claim.get("char_start"), claim.get("char_end")
        if text is None or not isinstance(start, int) or not isinstance(end, int) \
                or not 0 <= start < end <= len(text) or text[start:end] != claim.get("quote"):
            unmatched += 1
        else:
            matched += 1
    facts.append(f"{len(claims)} AI-derived claim(s), {len(data.get('entities') or [])} entit"
                 f"{'y' if len(data.get('entities') or []) == 1 else 'ies'}")
    facts.append(f"{matched} of {len(claims)} quote(s) are exactly the preserved text they name")
    if unchecked:
        problems.append(f"{unchecked} claim(s) do not name a text evidence file of this pack "
                        "with the same SHA-256")
    if unmatched:
        problems.append(f"{unmatched} claim quote(s) are not the preserved text they name")
    return facts, problems


CERTIFICATE_MODES = {"plain_fetch": "server", "rendered_browser": "server", "stealth_browser": "server",
                     "user_browser_extension": "extension", "user_screen_share": "shared_screen",
                     "user_own_files": "own_files",
                     "not_recorded": "not_recorded"}


def _check_capture_certificate(extract_dir: str, data, manifest: dict
                               ) -> tuple[list[str], list[str]]:
    """The capture method certificate's facts against the manifest it was read from: the same
    event, every evidence file with the same hash and none more, the same audit chain end and a
    method that matches the items' own capture_method. Its PDFs are checked by their hashes."""
    if not isinstance(data, dict) or data.get("schema") != "pagewitness-capture-certificate/1":
        return [], ["not a capture certificate this verifier knows"]
    problems = []
    if str(data.get("event_id")) != str(manifest.get("event_id")):
        problems.append("names another event than the manifest")
    stated = {(str(f.get("id")), f.get("sha256"))
              for f in data.get("files") or [] if isinstance(f, dict)}
    recorded = {(str(i.get("id")), i.get("file_hash_sha256"))
                for i in manifest.get("evidence_items") or []
                if isinstance(i, dict) and i.get("file_hash_sha256")}
    if stated != recorded:
        problems.append(f"lists {len(stated ^ recorded)} file hash(es) the manifest does not")
    stated_end = (data.get("audit") or {}).get("final_hash") or ""
    if stated_end != (manifest.get("audit_final_hash") or ""):
        problems.append("states another audit chain end than the manifest")
    method = (data.get("how") or {}).get("method")
    modes = {i.get("capture_method") for i in manifest.get("evidence_items") or []
             if isinstance(i, dict) and i.get("capture_method")}
    if method not in CERTIFICATE_MODES:
        problems.append(f"states an unknown method {str(method)[:40]!r}")
    elif modes and modes != {CERTIFICATE_MODES[method]}:
        problems.append(f"states method {method}, the items say {', '.join(sorted(modes))}")
    if problems:
        return [], problems
    return [f"method: {method}; {len(stated)} file hash(es) match the manifest"], []


def check_derived_files(extract_dir: str) -> CheckResult:
    """Case Pack 1.6 derived files: listed as derived, not evidence; never a failure.

    The result always passes. Problems are shown as warnings. Evidence checks
    never read these files, so a derived file can neither make a failing pack
    pass nor a passing pack fail on evidence grounds; changing one after export
    breaks the package signature, which covers every file.
    """
    name = "Derived Files (not evidence)"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, True, f"Cannot read manifest: {e}", warning=True)
    declared = manifest.get("derived_files") or []
    present = []
    derived_dir = os.path.join(extract_dir, "derived")
    if os.path.isdir(derived_dir):
        for root, _dirs, files in os.walk(derived_dir):
            for filename in files:
                present.append(os.path.relpath(os.path.join(root, filename), extract_dir).replace(os.sep, "/"))
    if not declared and not present:
        return CheckResult(name, True, "None in this package")
    lines: list[str] = []
    problems: list[str] = []
    if not isinstance(declared, list):
        declared = []
        problems.append("derived_files is not a list")
    paths = set()
    for item in declared:
        path = item.get("path") if isinstance(item, dict) else None
        if not _derived_path_ok(path):
            problems.append(f"{str(path)[:80]!r}: not a plain file under derived/ (ignored)")
            continue
        paths.add(path)
        full = Path(extract_dir, *PurePosixPath(path).parts)
        if full.is_symlink() or not full.is_file():
            problems.append(f"{path}: declared but missing")
            continue
        data_bytes = full.read_bytes()
        digest_ok = hashlib.sha256(data_bytes).hexdigest() == item.get("sha256") and len(data_bytes) == item.get("size")
        lines.append(f"{path}: derived, not evidence ({item.get('kind') or 'unknown kind'})"
                     + ("" if digest_ok else " - does not match its declared hash"))
        if not digest_ok:
            problems.append(f"{path}: does not match its declared hash")
        checker = {"ai_assessments": _check_ai_assessments,
                   "post_records": _check_post_records,
                   "media_text": _check_media_text,
                   "claims": _check_claims,
                   "capture_certificate": _check_capture_certificate}.get(item.get("kind"))
        if checker is not None:
            try:
                facts, more = checker(extract_dir, json.loads(data_bytes), manifest)
            except (ValueError, RecursionError):
                facts, more = [], ["not valid JSON"]
            lines.extend(f"  {fact}" for fact in facts)
            problems.extend(f"{path}: {problem}" for problem in more)
    for path in sorted(set(present) - paths):
        problems.append(f"{path}: present but not declared")
    detail = "\n".join(lines + [f"WARNING: {p}" for p in problems])
    return CheckResult(name, True, detail or "None in this package", warning=bool(problems))


def check_capture_outcome(extract_dir: str) -> CheckResult:
    """Case Pack 1.4: the declared outcome must agree with the evidence in the package."""
    name = "Capture Outcome"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    outcome = manifest.get("capture_outcome")
    if not outcome:
        return CheckResult(name, True, "Not declared (package older than format 1.4)")
    status = str(outcome.get("status") or "")
    reasons = outcome.get("reasons") or []
    items = [i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)]
    failures = [i for i in items if i.get("type") == "FETCH_FAILURE"]
    preserved = [i for i in items if i.get("type") != "FETCH_FAILURE" and _expects_evidence_file(i)]
    problems = []
    if status not in {"CAPTURED", "DEGRADED", "FAILED"}:
        problems.append(f"unknown capture status {status!r}")
    if status in {"CAPTURED", "DEGRADED"} and not preserved:
        problems.append(f"declared {status} but no preserved evidence is listed")
    if status in {"CAPTURED", "DEGRADED"} and failures:
        problems.append(f"declared {status} but the package holds a fetch failure record")
    if status == "CAPTURED" and reasons:
        problems.append("declared CAPTURED but lists what is missing")
    if status == "DEGRADED" and not reasons:
        problems.append("declared DEGRADED without saying what is missing")
    if problems:
        return CheckResult(name, False, "; ".join(problems), exit_code=2)
    detail = f"{status}: {', '.join(str(r) for r in reasons)}" if reasons else status
    return CheckResult(name, True, detail)


PROVENANCE_SINCE = (1, 7)
CAPTURE_METHODS = {"server", "extension", "shared_screen", "own_files", "not_recorded"}
_METHOD_WORDS = {
    "server": "a capture by the PageWitness server",
    "extension": "a capture sent by the investigator's browser extension",
    "shared_screen": "a capture of the investigator's shared screen",
    "own_files": "files the user made on their own device and sent; not a capture by the server",
    "not_recorded": "a capture whose method was not recorded when it was made",
}


def _format_version(manifest: dict) -> tuple[int, int]:
    version = str(
        manifest.get("package_format_version") or manifest.get("manifest_version") or "1.0"
    )
    try:
        major, minor = version.split(".")[:2]
        return int(major), int(minor)
    except ValueError:
        return 0, 0


def _capture_record_method(items: list[dict]) -> dict | None:
    """The capture_method of the pack's capture record (EXTRACTION_META), as the report reads it."""
    for item in items:
        metadata = item.get("capture_metadata")
        if item.get("type") == "EXTRACTION_META" and isinstance(metadata, dict) \
                and isinstance(metadata.get("capture_method"), dict):
            return metadata["capture_method"]
    return None


def check_capture_provenance(extract_dir: str) -> CheckResult:
    """Case Pack 1.7: every evidence item states how it was captured.

    Server captures also state, per item, whether it came from the browser's one page load
    (same_page_load true/false, or null when the capture recorded no page load). A 1.7 pack
    that leaves any of it out passes with a warning; a pack that contradicts its own capture
    record fails. Older packs do not state it per item and pass as before.
    """
    name = "Capture Provenance"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    items = [i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)]
    record = _capture_record_method(items)
    record_mode = record.get("capture_mode") if record else None
    record_mode = record_mode if isinstance(record_mode, str) else None
    if _format_version(manifest) < PROVENANCE_SINCE:
        detail = "Not stated per item: this package format is older than 1.7"
        if record_mode:
            detail += f"; its capture record states {_METHOD_WORDS.get(record_mode, record_mode)}"
        return CheckResult(name, True, detail)
    gaps: list[str] = []
    problems: list[str] = []
    block = manifest.get("provenance")
    if not isinstance(block, dict):
        block = {}
        gaps.append("the manifest has no provenance statement")
    pack_mode = block.get("capture_method")
    if record_mode and pack_mode and pack_mode != record_mode:
        problems.append(f"the pack states a {pack_mode} capture, "
                        f"its capture record a {record_mode} one")
    one_load = ((record or {}).get("same_page_load") or {}).get("one_page_load") \
        if isinstance((record or {}).get("same_page_load"), dict) else None
    unstated = no_flag = differ = 0
    counts: dict[str, int] = {}
    loads = {True: 0, False: 0, None: 0}
    for item in items:
        mode = item.get("capture_method")
        if not isinstance(mode, str) or mode not in CAPTURE_METHODS:
            unstated += 1
            continue
        counts[mode] = counts.get(mode, 0) + 1
        if pack_mode and mode != pack_mode:
            differ += 1
        if mode != "server":
            continue
        flag = item.get("same_page_load", "absent")
        if not (flag is None or isinstance(flag, bool)):
            no_flag += 1
            continue
        loads[flag] += 1
        if flag is True and one_load is False:
            problems.append(f"{str(item.get('id'))[:12]}: states the same page load, but the "
                            "capture record says the browser loaded the page more than once")
    if differ:
        problems.append(f"{differ} item(s) state a capture method other than the pack's")
    if unstated:
        gaps.append(f"{unstated} of {len(items)} evidence item(s) do not state how they "
                    "were captured")
    if no_flag:
        gaps.append(f"{no_flag} server-captured item(s) do not state whether they come from the "
                    "browser's one page load")
    if counts.get("not_recorded"):
        gaps.append(f"{counts['not_recorded']} item(s): the capture method was not recorded when "
                    "the capture was made")
    if problems:
        return CheckResult(name, False, "; ".join(problems[:10]), exit_code=2)
    lines = [f"{_METHOD_WORDS.get(mode, mode)}: {count} of {len(items)} item(s)"
             for mode, count in sorted(counts.items())]
    if counts.get("server"):
        lines.append(f"same page load: {loads[True]} item(s) from the browser's one page load, "
                     f"{loads[False]} not from it (separate requests, records or extracted text), "
                     f"{loads[None]} with no page load recorded")
    if not items:
        lines.append("No evidence items")
    return CheckResult(name, True, "\n".join(lines + [f"WARNING: {gap}" for gap in gaps]),
                       warning=bool(gaps))


PROVENANCE_PREFIX = "sentinel-provenance/"
PROVENANCE_READS = 2  # the newest provenance schema this verifier checks
CLOCK_STATES = {"SYNCED", "UNSYNCED", "UNKNOWN"}


def _opt_str(value) -> bool:
    return value is None or isinstance(value, str)


def _provenance_problems(manifest: dict, block: dict) -> list[str]:
    """Schema 2: the block must be well formed and agree with the rest of the signed manifest."""
    problems: list[str] = []
    urls = block.get("urls")
    if not isinstance(urls, dict):
        problems.append("urls is missing")
        urls = {}
    for key in ("original_url", "captured_url", "final_url"):
        if not _opt_str(urls.get(key)):
            problems.append(f"urls.{key} is not an address")
    chain = urls.get("redirect_chain")
    if not isinstance(chain, list) or not all(isinstance(url, str) for url in chain):
        problems.append("urls.redirect_chain is not a list of addresses")
        chain = []
    for key, top in (("captured_url", "captured_url"), ("final_url", "final_url")):
        if key in urls and top in manifest and urls.get(key) != manifest.get(top):
            problems.append(f"urls.{key} differs from the manifest's {top}")
    if "redirect_chain" in manifest and chain != list(manifest.get("redirect_chain") or []):
        problems.append("urls.redirect_chain differs from the manifest's redirect_chain")
    for part in ("recipe", "build", "clock", "egress"):
        if not isinstance(block.get(part), dict):
            problems.append(f"{part} is missing")
    build = block.get("build") if isinstance(block.get("build"), dict) else {}
    pack_app = ((build.get("pack") or {}).get("app") or {}) if isinstance(build.get("pack"), dict) else {}
    if pack_app.get("version") is not None and manifest.get("sentinel_version") is not None \
            and pack_app.get("version") != manifest.get("sentinel_version"):
        problems.append("build.pack.app.version differs from the manifest's sentinel_version")
    clock = block.get("clock") if isinstance(block.get("clock"), dict) else {}
    if clock:
        state, offset, threshold = clock.get("state"), clock.get("offset_ms"), clock.get("threshold_ms")
        if state not in CLOCK_STATES:
            problems.append(f"clock.state {state!r} is not one of {sorted(CLOCK_STATES)}")
        if offset is not None and (isinstance(offset, bool) or not isinstance(offset, int)):
            problems.append("clock.offset_ms is not a whole number of milliseconds")
            offset = None
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold <= 0:
            problems.append("clock.threshold_ms is not a positive whole number")
            threshold = None
        if threshold is not None and isinstance(clock.get("beyond_threshold"), bool):
            beyond = state == "SYNCED" and offset is not None and abs(offset) > threshold
            if clock["beyond_threshold"] != beyond:
                problems.append("clock.beyond_threshold contradicts clock.offset_ms and threshold_ms")
        elif "beyond_threshold" in clock:
            problems.append("clock.beyond_threshold is not true or false")
    egress = block.get("egress") if isinstance(block.get("egress"), dict) else {}
    if egress:
        method = block.get("capture_method")
        fetched = egress.get("fetched_by")
        if method == "server" and fetched != "server":
            problems.append("egress.fetched_by contradicts a server capture")
        if method in ("extension", "shared_screen", "own_files") and fetched == "server":
            problems.append("egress.fetched_by says the server fetched a capture sent by a browser")
        if not isinstance(egress.get("server_address_disclosed"), bool):
            problems.append("egress.server_address_disclosed is not true or false")
    return problems


def check_provenance_record(extract_dir: str) -> CheckResult:
    """The manifest's provenance block: whether it is there, its schema, and (schema 2) that it
    is well formed and agrees with the rest of the manifest. Packs without it pass as before."""
    name = "Provenance Record"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    block = manifest.get("provenance")
    if block is None or block == {}:
        return CheckResult(name, True, "No provenance block: the pack was made before Case Pack 1.7",
                           facts={"schema_version": None})
    if not isinstance(block, dict):
        return CheckResult(name, False, "the provenance block is not an object", exit_code=2,
                           status="PROVENANCE_INVALID")
    fmt = str(block.get("format") or "")
    version = block.get("schema_version")
    if version is None and fmt == PROVENANCE_PREFIX + "1":
        version = 1
    if not fmt.startswith(PROVENANCE_PREFIX) or isinstance(version, bool) \
            or not isinstance(version, int) or fmt != f"{PROVENANCE_PREFIX}{version}":
        return CheckResult(name, False, f"the provenance block names format {fmt!r} and schema "
                           f"{version!r}, which do not agree", exit_code=2, status="PROVENANCE_INVALID")
    facts = {"schema_version": version}
    if version == 1:
        return CheckResult(name, True, f"Present, schema 1 ({fmt}): how the capture was made; it "
                           "states no addresses, recipe, build, clock check or egress", facts=facts)
    if version > PROVENANCE_READS:
        return CheckResult(name, True, f"Present, schema {version} ({fmt})\nWARNING: this verifier "
                           f"reads provenance schemas up to {PROVENANCE_READS}; the block was not "
                           "checked (it is signed with the rest of the manifest)",
                           warning=True, facts=facts)
    problems = _provenance_problems(manifest, block)
    if problems:
        return CheckResult(name, False, f"schema {version}: " + "; ".join(problems[:10]),
                           exit_code=2, status="PROVENANCE_INVALID", facts=facts)
    urls, recipe, build = block["urls"], block["recipe"], block["build"]
    clock, egress = block["clock"], block["egress"]
    capture = build.get("capture") if isinstance(build.get("capture"), dict) else {}
    app = capture.get("app") if isinstance(capture.get("app"), dict) else {}
    browser = capture.get("browser") if isinstance(capture.get("browser"), dict) else {}
    chain = urls.get("redirect_chain") or []
    lines = [
        f"Present, schema {version} ({fmt})",
        f"Original address: {urls.get('original_url') or 'not recorded'}",
        f"Final address: {urls.get('final_url') or 'not recorded'} "
        f"({len(chain)} address(es) in the redirect chain)",
        "Recipe: " + ("recorded" if recipe.get("recorded") is not False
                      else "not recorded (a capture made before the recipe was recorded)"),
        "Captured by: " + (f"{app.get('name') or 'PageWitness'} {app.get('version')}"
                           + (f" (commit {app['commit']})" if app.get("commit") else "")
                           if app else "a build that was not recorded")
        + (f"; {browser.get('name') or browser.get('renderer')} {browser.get('version')}"
           if browser.get("version") else ""),
        f"Server clock: {clock.get('statement') or clock.get('state')}",
        f"Egress: {egress.get('statement') or egress.get('fetched_by')}",
    ]
    warning = bool(clock.get("beyond_threshold"))
    if warning:
        lines.append(f"WARNING: the server clock was off by {clock.get('offset_ms')} ms at capture, "
                     f"beyond the {clock.get('threshold_ms')} ms threshold the pack states")
    facts["clock_beyond_threshold"] = warning
    return CheckResult(name, True, "\n".join(lines), warning=warning, facts=facts)


def check_key_status(signature: CheckResult, timestamps: CheckResult | None,
                     key_states: dict[str, dict]) -> CheckResult | None:
    """A signer the reader marked retired or compromised (None when it is neither).

    Compromised since D: the pack passes only when a time stamp over its signed contents, from
    an authority that chains to the supplied trust anchors, is older than D (the contents existed
    before the key could be misused); the result says so. Otherwise it fails KEY_COMPROMISED."""
    name = "Signing Key Status"
    signer = (signature.facts or {}).get("signer") if signature.passed else None
    state = key_states.get(signer or "")
    if not state:
        return None
    short = f"{signer[:16]}..."
    if state["status"] == "retired":
        return CheckResult(name, True, f"Signed by key {short}, retired by rotation: the issuer "
                           "still lists it for packs it signed while it was active")
    since = state["since"]
    facts = (timestamps.facts or {}) if timestamps is not None else {}
    anchored = bool(timestamps is not None and timestamps.passed and facts.get("anchors_supplied"))
    stamps = [stamp for stamp in facts.get("stamps") or []
              if stamp.get("subject") == "casepack_payload_hash" and stamp.get("gen_time")]
    earliest = min(stamps, key=lambda stamp: stamp["gen_time"]) if stamps else None
    reported = f"Signed by key {short}, reported compromised since {_utc(since)}"
    if anchored and earliest and earliest["gen_time"] < since:
        return CheckResult(
            name, True,
            f"{reported}.\nWARNING: this pack still stands: {earliest['authority']} stamped its "
            f"signed contents at {_utc(earliest['gen_time'])}, before that date, so they existed "
            "before the key could be misused. Anything this key signed after that date proves "
            "nothing.", warning=True,
        )
    if not anchored:
        why = ("its time stamps were not verified against trust anchors (--trust-anchors), so "
               "none can show the pack is older than the compromise")
    elif not earliest:
        why = "no time stamp covers its signed contents, so nothing shows it is older than the compromise"
    else:
        why = (f"its earliest time stamp over the signed contents, {_utc(earliest['gen_time'])} "
               f"by {earliest['authority']}, is not before that date")
    return CheckResult(name, False, f"{reported}: {why}", exit_code=2, status="KEY_COMPROMISED")


def _check_warc_digest(value, data: bytes) -> bool | None:
    """True/False for a recomputed labelled digest, None for an unknown algorithm."""
    if not value or ":" not in value:
        return None
    algorithm, _, encoded = value.partition(":")
    algorithm = algorithm.strip().lower().replace("-", "")
    if algorithm not in {"sha1", "sha256", "sha512"}:
        return None
    digest = hashlib.new(algorithm, data).digest()
    encoded = encoded.strip()
    return encoded in {base64.b32encode(digest).decode("ascii"), digest.hex()}


def verify_warc_file(path: str) -> tuple[dict, list[str]]:
    """Parse a gzip-per-record WARC and recompute every record digest.

    Returns (stats, problems). Self-contained: no warcio needed to verify.
    """
    stats = {"records": 0, "response": 0, "request": 0, "warcinfo": 0, "truncated": 0,
             "digests_checked": 0, "payloads": {}}
    problems: list[str] = []
    try:
        for position, member in enumerate(_iter_gzip_members(path)):
            if position >= WARC_MAX_RECORDS:
                problems.append("too many WARC records")
                break
            head_end = member.find(b"\r\n\r\n")
            if head_end < 0:
                problems.append(f"record {position}: no WARC header terminator")
                continue
            lines = member[:head_end].decode("utf-8", errors="replace").split("\r\n")
            if lines[0] not in {"WARC/1.1", "WARC/1.0"}:
                problems.append(f"record {position}: not a WARC/1.x record")
                continue
            headers: dict[str, str] = {}
            for line in lines[1:]:
                name, sep, value = line.partition(":")
                if sep:
                    headers[name.strip().lower()] = value.strip()
            try:
                length = int(headers.get("content-length", ""))
            except ValueError:
                problems.append(f"record {position}: invalid Content-Length")
                continue
            block = member[head_end + 4: head_end + 4 + length]
            if len(block) != length or member[head_end + 4 + length:] != b"\r\n\r\n":
                problems.append(f"record {position}: block length does not match Content-Length")
                continue
            kind = headers.get("warc-type", "")
            for required in ("warc-record-id", "warc-date", "warc-type"):
                if not headers.get(required):
                    problems.append(f"record {position}: missing {required}")
            if position == 0 and kind != "warcinfo":
                problems.append("first WARC record is not warcinfo")
            if kind in {"response", "request"} and not headers.get("warc-target-uri"):
                problems.append(f"record {position}: {kind} without WARC-Target-URI")
            stats["records"] += 1
            if kind in {"response", "request", "warcinfo"}:
                stats[kind] += 1
            if headers.get("warc-truncated"):
                stats["truncated"] += 1
            block_ok = _check_warc_digest(headers.get("warc-block-digest"), block)
            if block_ok is False:
                problems.append(f"record {position}: WARC-Block-Digest mismatch")
            elif block_ok:
                stats["digests_checked"] += 1
            if kind in {"response", "request"} and headers.get("warc-payload-digest"):
                split = block.find(b"\r\n\r\n")
                payload = block[split + 4:] if split >= 0 else b""
                payload_ok = _check_warc_digest(headers.get("warc-payload-digest"), payload)
                if kind == "response":  # each embedded file's own SHA-256, by its record id
                    record_id = headers.get("warc-record-id")
                    stats["payloads"][record_id] = hashlib.sha256(payload).hexdigest()
                if payload_ok is False:
                    problems.append(f"record {position}: WARC-Payload-Digest mismatch")
                elif payload_ok:
                    stats["digests_checked"] += 1
            elif kind == "response":
                problems.append(f"record {position}: response without WARC-Payload-Digest")
    except (OSError, ValueError, zlib.error) as exc:
        problems.append(f"WARC is not a valid gzip-per-record archive ({exc})")
    if stats["records"] == 0 and not problems:
        problems.append("WARC contains no records")
    return stats, problems


def check_capture_archives(extract_dir: str) -> CheckResult:
    """Case Pack 1.3: WARC/HAR network archive, MHTML, PDF and page metadata are
    well-formed; WARC record digests recompute; counts match capture metadata."""
    name = "Capture Archives"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    items = [
        i for i in manifest.get("evidence_items") or []
        if isinstance(i, dict) and i.get("type") in ARCHIVE_TYPES and _expects_evidence_file(i)
    ]
    index = manifest.get("resource_hashes") or []
    if not items:
        if index:
            return CheckResult(name, False, "The manifest lists embedded resources but the "
                               "package has no network archive", exit_code=2)
        return CheckResult(name, True, "No network archive / page copies in this package")
    if not _uses_evidence_tree(manifest):
        return CheckResult(name, False, "Page archives require the evidence-tree layout", exit_code=2)
    if _load_package_metadata(extract_dir).get("evidence_files_included") is False:
        return CheckResult(name, True, "WARNING: evidence files are not included; archives were not verified",
                           warning=True)
    problems: list[str] = []
    notes: list[str] = []
    payloads: dict = {}
    for item in items:
        item_id = str(item.get("id"))
        kind = item.get("type")
        meta = item.get("capture_metadata") or {}
        try:
            path = resolve_export_path(extract_dir, item.get("export_path"))
        except ValueError as exc:
            problems.append(f"{item_id}: {exc}")
            continue
        size = os.path.getsize(path)
        if kind == "WARC_ARCHIVE":
            stats, warc_problems = verify_warc_file(path)
            payloads.update(stats["payloads"])
            problems.extend(f"{item_id}: {problem}" for problem in warc_problems[:20])
            if meta.get("records") is not None and meta.get("records") != stats["records"]:
                problems.append(f"{item_id}: WARC has {stats['records']} records, capture metadata says {meta.get('records')}")
            notes.append(f"WARC {stats['records']} records ({stats['response']} responses, "
                         f"{stats['truncated']} truncated, {stats['digests_checked']} digests recomputed)")
            continue
        if kind == "PAGE_PDF":
            with open(path, "rb") as handle:
                head = handle.read(8)
                handle.seek(max(0, size - 2048))
                tail = handle.read()
            if not head.startswith(b"%PDF-") or b"%%EOF" not in tail:
                problems.append(f"{item_id}: page PDF is not a complete PDF document")
            else:
                notes.append("PDF ok")
            continue
        if kind == "MHTML_SNAPSHOT":
            with open(path, "rb") as handle:
                head = handle.read(64 * 1024).lower()
            if b"mime-version:" not in head or b"multipart/related" not in head:
                problems.append(f"{item_id}: MHTML snapshot has no multipart/related MIME header")
            else:
                notes.append("MHTML ok")
            continue
        if size > JSON_ARTIFACT_MAX_BYTES:
            problems.append(f"{item_id}: {kind} too large to verify")
            continue
        try:
            with open(path, "rb") as handle:
                document = json.loads(handle.read().decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            problems.append(f"{item_id}: {kind} is not valid JSON ({str(exc)[:80]})")
            continue
        if kind == "HAR_ARCHIVE":
            entries = (document.get("log") or {}).get("entries") if isinstance(document, dict) else None
            if not isinstance(entries, list):
                problems.append(f"{item_id}: HAR has no log.entries list")
            elif meta.get("entries") is not None and meta.get("entries") != len(entries):
                problems.append(f"{item_id}: HAR has {len(entries)} entries, capture metadata says {meta.get('entries')}")
            else:
                notes.append(f"HAR {len(entries)} entries")
        elif kind == "PAGE_METADATA":
            if not isinstance(document, dict) or document.get("format") != "sentinel-page-metadata/1":
                problems.append(f"{item_id}: page metadata has an unknown format")
            else:
                notes.append("page metadata ok")
    if index:
        # The manifest's signed index of embedded files (CSS, JS, images, media...): each must be
        # the WARC record it names, byte for byte, so one file can be checked on its own.
        wrong = [entry for entry in index if not isinstance(entry, dict)
                 or payloads.get(entry.get("record_id")) != entry.get("sha256")]
        if wrong:
            problems.append(f"{len(wrong)} of {len(index)} embedded resource hash(es) in the "
                            "manifest do not match their WARC record")
        else:
            notes.append(f"{len(index)} embedded resource(s) each match their own SHA-256 in "
                         "the manifest")
    if problems:
        return CheckResult(name, False, f"{len(problems)} problem(s):\n" + "\n".join(problems[:50]), exit_code=2)
    return CheckResult(name, True, "; ".join(notes))


def check_device_signature(extract_dir: str) -> CheckResult | None:
    """A capture the extension signed on the user's device: its upload manifest, kept byte for
    byte in the pack, must verify under the install's public key the capture record names (and
    the key must have that SHA-256). None when the pack states no device signature."""
    name = "Signed on the User's Device"
    try:
        manifest = _load_manifest(extract_dir)
    except Exception:
        return None
    items = [i for i in manifest.get("evidence_items") or [] if isinstance(i, dict)]
    signed = next((((i.get("capture_metadata") or {}).get("browser_capture") or {})
                   .get("device_signature") for i in items
                   if ((i.get("capture_metadata") or {}).get("browser_capture") or {})
                   .get("device_signature")), None)
    if not isinstance(signed, dict):
        return None
    if not signed.get("verified"):
        return CheckResult(name, True, "WARNING: the install that sent this capture has a "
                           "registered key but did not sign it", warning=True)
    upload = next((i for i in items if (i.get("capture_metadata") or {}).get("variant")
                   == "browser_upload_manifest"), None)
    if _load_package_metadata(extract_dir).get("evidence_files_included") is False:
        return CheckResult(name, True, "WARNING: evidence files are not included; the device "
                           "signature was not checked", warning=True)
    try:
        import base64

        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        if upload is None:
            raise ValueError("the signed upload manifest is not in the package")
        with open(resolve_export_path(extract_dir, upload.get("export_path")), "rb") as handle:
            data = handle.read()
        der = base64.b64decode(str(signed.get("public_key_spki_base64") or ""), validate=True)
        if hashlib.sha256(der).hexdigest() != signed.get("key_sha256"):
            raise ValueError("the public key does not have the SHA-256 the record names")
        raw = base64.b64decode(str(signed.get("signature_base64") or ""), validate=True)
        if len(raw) != 64:
            raise ValueError("not a P-256 signature")
        key = load_der_public_key(der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            raise ValueError("not an ECDSA P-256 key")
        signature = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                         int.from_bytes(raw[32:], "big"))
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except ImportError:
        return CheckResult(name, True, "WARNING: the cryptography package is not installed; the "
                           "device signature was not checked", warning=True)
    except (ValueError, InvalidSignature) as exc:
        reason = str(exc) or "the signature does not verify"
        return CheckResult(name, False, f"Device signature: {reason}", exit_code=2)
    return CheckResult(name, True, (
        f"The upload manifest was signed on the user's device by extension install "
        f"{signed.get('install_id')} (key SHA-256 {str(signed.get('key_sha256'))[:16]}...), "
        "and the signature verifies. It shows the files left that install as listed; it does not "
        "show what the page was."))


def _manifest_payload_bytes(manifest: dict) -> bytes:
    manifest_for_hash = dict(manifest)
    manifest_for_hash.pop("signature", None)
    return json.dumps(manifest_for_hash, indent=2, sort_keys=True, default=str).encode("utf-8")


def _compute_casepack_payload_hash(extract_dir: str, manifest: dict) -> str:
    records = []
    for root, _dirs, files in os.walk(extract_dir):
        for filename in files:
            path = os.path.join(root, filename)
            arcname = os.path.relpath(path, extract_dir).replace(os.sep, "/")
            if arcname.startswith("timestamp_tokens/") or arcname == "timestamps.json":
                continue
            if arcname == "manifest.json":
                content = _manifest_payload_bytes(manifest)
            else:
                with open(path, "rb") as f:
                    content = f.read()
            records.append({
                "path": arcname,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
            })
    canonical = json.dumps(
        sorted(records, key=lambda r: r["path"]),
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def manifest_self_hash_ok(manifest: dict) -> bool | None:
    """Whether manifest.json still matches the manifest_hash it records (None: it records none).

    The packager hashes the manifest without manifest_hash and signature, as JSON with indent 2
    and sorted keys; the case builder does the same since LE readiness item 7. Only used to name
    what changed when the signature fails: it never makes a pack pass or fail on its own.
    """
    recorded = manifest.get("manifest_hash")
    if not isinstance(recorded, str) or len(recorded) != 64:
        return None
    body = {key: value for key, value in manifest.items() if key not in ("manifest_hash", "signature")}
    digest = hashlib.sha256(
        json.dumps(body, indent=2, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    return digest == recorded.lower()


def _normalize_key_hex(value: str) -> str:
    return value.strip().lower().removeprefix("0x")


def load_trusted_keys(public_keys: list[str] | None, trusted_keys_file: str | None) -> set[str]:
    """Collect pinned Ed25519 public keys (64 hex chars each)."""
    keys = {_normalize_key_hex(k) for k in (public_keys or []) if k and k.strip()}
    if trusted_keys_file:
        with open(trusted_keys_file, encoding="utf-8") as handle:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    keys.add(_normalize_key_hex(line))
    keys = {key.split()[0] if key.split() else key for key in keys}
    for key in keys:
        if len(key) != 64 or any(ch not in "0123456789abcdef" for ch in key):
            raise ValueError(f"Invalid Ed25519 public key (expected 64 hex chars): {key[:20]}...")
    return keys


def parse_utc_moment(text: str) -> datetime:
    """A moment in UTC: "2026-11-01" (00:00 UTC that day) or ISO 8601 with Z or an offset.

    A time without an offset is refused: a compromise date must not depend on a time zone."""
    value = str(text or "").strip()
    if len(value) == 10:
        value += "T00:00:00+00:00"
    value = value.replace("Z", "+00:00").replace("z", "+00:00")
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError(f"the moment {text!r} has no offset; write it in UTC, e.g. 2026-11-01T00:00:00Z")
    return moment.astimezone(timezone.utc)


def load_key_states(trusted_keys_file: str | None, compromised: list[str] | None) -> dict[str, dict]:
    """What the reader says of the pinned keys beyond "trusted" (docs/VERIFIER.md, key lifecycle).

    In --trusted-keys a line may say ``<hex> retired`` or ``<hex> compromised <UTC moment>``;
    --compromised-key takes ``<hex>@<UTC moment>``. A compromised key is trusted only for packs
    whose signed contents an anchored time stamp shows existed before that moment."""
    states: dict[str, dict] = {}

    def add(key: str, words: list[str], where: str) -> None:
        key = _normalize_key_hex(key)
        if len(key) != 64 or any(ch not in "0123456789abcdef" for ch in key):
            raise ValueError(f"Invalid Ed25519 public key in {where}: {key[:20]}...")
        if not words:
            return
        if words[0] == "retired" and len(words) == 1:
            states.setdefault(key, {"status": "retired"})
        elif words[0] == "compromised" and len(words) == 2:
            since = parse_utc_moment(words[1])
            earlier = states.get(key, {}).get("since")
            states[key] = {"status": "compromised", "since": min(since, earlier) if earlier else since}
        else:
            raise ValueError(f"{where}: expected '<key>', '<key> retired' or "
                             f"'<key> compromised <UTC moment>', got {' '.join(words)!r}")

    if trusted_keys_file:
        with open(trusted_keys_file, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split("#", 1)[0].split()
                if parts:
                    add(parts[0], [parts[1].lower(), *parts[2:]] if len(parts) > 1 else [],
                        trusted_keys_file)
    for value in compromised or []:
        key, _, since = str(value).partition("@")
        if not since:
            raise ValueError(f"--compromised-key expects <hex>@<UTC moment>, got {value!r}")
        add(key, ["compromised", since], "--compromised-key")
    return states


def check_signature(
    zip_path: str,
    extract_dir: str,
    allow_unsigned: bool = False,
    trusted_keys: set[str] | None = None,
    allow_unpinned: bool = False,
) -> CheckResult:
    """Verify Ed25519 signature over the canonical Case Pack payload hash.

    With trusted_keys, the signer must be one of the pinned keys. Without them
    the key embedded in the manifest is used and the result carries a warning,
    because a self-asserted key does not authenticate who signed the package.
    """
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult("Ed25519 Signature", False, f"Cannot read manifest: {e}", exit_code=1)

    sig_block = manifest.get("signature")
    if not sig_block or not isinstance(sig_block, dict):
        if allow_unsigned:
            return CheckResult(
                "Ed25519 Signature", True,
                "WARNING: no signature in manifest (unsigned bundle, allowed by --allow-unsigned)",
                warning=True,
            )
        return CheckResult(
            "Ed25519 Signature", False,
            "No signature in manifest (unsigned bundle). Use --allow-unsigned to accept.",
            exit_code=2
        )

    sig_hex = sig_block.get("signature_hex")
    pub_hex = sig_block.get("public_key_hex")
    payload_hash_hex = sig_block.get("payload_hash_hex")
    signed_subject = sig_block.get("signed_subject")
    if not sig_hex or not pub_hex:
        return CheckResult(
            "Ed25519 Signature", False,
            "Signature block present but missing signature_hex or public_key_hex",
            exit_code=2
        )

    if signed_subject != "casepack_payload_hash" or not payload_hash_hex:
        return CheckResult(
            "Ed25519 Signature", False,
            "Signature block must identify signed_subject=casepack_payload_hash and payload_hash_hex",
            exit_code=2
        )

    recomputed_payload_hash = _compute_casepack_payload_hash(extract_dir, manifest)
    if recomputed_payload_hash != payload_hash_hex:
        # Which part changed: the manifest itself when its own recorded hash no longer holds,
        # otherwise another signed file (or the manifest with its hash restated).
        edited = manifest_self_hash_ok(manifest) is False
        return CheckResult(
            "Ed25519 Signature", False,
            f"payload_hash mismatch: computed={recomputed_payload_hash[:16]}... vs signed={payload_hash_hex[:16]}..."
            + ("\nmanifest.json no longer matches its own manifest_hash: the manifest was edited"
               if edited else ""),
            exit_code=2, status="MANIFEST_EDITED" if edited else "SIGNED_CONTENT_CHANGED",
        )

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return CheckResult(
            "Ed25519 Signature", False,
            "The 'cryptography' package is required to verify signatures (pip install cryptography)",
            exit_code=1,
        )

    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub_key.verify(bytes.fromhex(sig_hex), bytes.fromhex(recomputed_payload_hash))
    except Exception as e:
        return CheckResult("Ed25519 Signature", False, f"INVALID: {e}", exit_code=2)

    fingerprint = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]
    signer = {"signer": _normalize_key_hex(pub_hex)}
    if trusted_keys:
        if _normalize_key_hex(pub_hex) not in trusted_keys:
            return CheckResult(
                "Ed25519 Signature", False,
                f"UNTRUSTED SIGNER: package was signed by key {pub_hex[:16]}... "
                f"(fingerprint {fingerprint}), which is not one of the "
                f"{len(trusted_keys)} trusted PageWitness key(s)",
                exit_code=2,
            )
        return CheckResult(
            "Ed25519 Signature", True,
            f"Valid signature by trusted key {pub_hex[:16]}... (fingerprint {fingerprint})",
            facts=signer,
        )
    if allow_unpinned:
        return CheckResult(
            "Ed25519 Signature", True,
            f"Valid payload hash signature (pubkey: {pub_hex[:16]}...)\n"
            "WARNING: signer NOT authenticated - the public key comes from the package itself "
            "(allowed by --allow-unpinned-key).",
            warning=True, facts=signer,
        )
    return CheckResult(
        "Ed25519 Signature", False,
        f"SIGNER UNKNOWN: the signature is consistent, but with key {pub_hex[:16]}... "
        f"(fingerprint {fingerprint}) that came with the package, so anyone could have made it. "
        "Compare the fingerprint with the issuer's /verify page and re-run with "
        "--public-key <issuer key>, or use --allow-unpinned-key to accept this.",
        exit_code=6,
    )


GENESIS_HASH = "0" * 64
AUDIT_HASH_EXCLUDE_FIELDS = frozenset({"prev_hash", "entry_hash"})


def _canonical_json(obj: dict, exclude_fields=AUDIT_HASH_EXCLUDE_FIELDS) -> bytes:
    """Byte-identical to src.core.canonical_json.canonical_json for JSON-decoded input.

    JSON-decoded values are already plain dict/list/str/int/float/bool/None, so
    PageWitness's type coercion (datetime/UUID) is the identity here. Kept inline so
    the verifier never depends on the PageWitness source tree being importable.
    """
    filtered = {str(k): v for k, v in obj.items() if k not in exclude_fields}
    return json.dumps(
        filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _chain_hash(prev_hash: str, data: bytes) -> str:
    hasher = hashlib.sha256()
    hasher.update(prev_hash.encode("utf-8"))
    hasher.update(data)
    return hasher.hexdigest()


def _entry_sequence(entry: dict) -> int:
    full = entry.get("full_entry") or {}
    return int(full.get("sequence_number", entry.get("sequence", 0)) or 0)


def check_audit_chain(extract_dir: str) -> CheckResult:
    """Verify audit hash-chain integrity offline and bind it to the signed manifest."""
    chain_path = os.path.join(extract_dir, "audit_chain.json")
    try:
        chain_data = _load_json(chain_path)
    except Exception as e:
        return CheckResult("Audit Chain", False, f"Cannot read audit_chain.json: {e}", exit_code=1)

    entries = chain_data.get("entries", []) if isinstance(chain_data, dict) else []
    if not entries:
        return CheckResult(
            "Audit Chain", False,
            "No audit entries found — expected at least one",
            exit_code=3
        )

    entries = sorted(entries, key=_entry_sequence)

    first = entries[0]
    genesis_seq = _entry_sequence(first)
    if genesis_seq != 1:
        return CheckResult(
            "Audit Chain", False,
            f"Genesis sequence is {genesis_seq}, expected 1", exit_code=3
        )
    if first.get("prev_hash", "") != GENESIS_HASH:
        return CheckResult("Audit Chain", False, "Genesis prev_hash mismatch", exit_code=3)

    prev_hash = GENESIS_HASH
    prev_seq = 0
    for entry in entries:
        full_entry = entry.get("full_entry")
        stored_hash = entry.get("entry_hash", "")
        seq = _entry_sequence(entry)
        if not isinstance(full_entry, dict) or not full_entry:
            return CheckResult(
                "Audit Chain", False,
                f"Entry at seq {seq} has no full_entry; hash cannot be recomputed", exit_code=3
            )
        if entry.get("prev_hash", "") != prev_hash:
            return CheckResult(
                "Audit Chain", False,
                f"Broken link at seq {seq}: prev_hash mismatch", exit_code=3
            )
        computed = _chain_hash(prev_hash, _canonical_json(full_entry))
        if computed != stored_hash:
            return CheckResult(
                "Audit Chain", False,
                f"Hash mismatch at seq {seq}: computed={computed[:16]}... stored={stored_hash[:16]}...",
                exit_code=3
            )
        if seq != prev_seq + 1:
            return CheckResult(
                "Audit Chain", False, f"Sequence gap: {seq} follows {prev_seq}", exit_code=3
            )
        prev_seq = seq
        prev_hash = stored_hash

    # Bind audit_chain.json to the (signed) manifest so the chain cannot be swapped.
    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult("Audit Chain", False, f"Cannot read manifest: {e}", exit_code=1)
    final_hash = manifest.get("audit_final_hash")
    if final_hash and final_hash != prev_hash:
        return CheckResult(
            "Audit Chain", False,
            "audit_chain.json final hash does not match manifest.audit_final_hash", exit_code=3
        )
    expected_length = manifest.get("audit_chain_length")
    if isinstance(expected_length, int) and expected_length != len(entries):
        return CheckResult(
            "Audit Chain", False,
            f"audit_chain.json has {len(entries)} entries, manifest declares {expected_length}",
            exit_code=3,
        )
    manifest_hashes = [
        e.get("entry_hash") for e in manifest.get("audit_entries") or [] if isinstance(e, dict)
    ]
    if manifest_hashes and manifest_hashes != [e.get("entry_hash") for e in entries]:
        return CheckResult(
            "Audit Chain", False,
            "audit_chain.json entries differ from manifest.audit_entries", exit_code=3
        )
    if not final_hash:
        return CheckResult(
            "Audit Chain", True,
            f"{len(entries)} entries verified, chain intact\n"
            "WARNING: manifest has no audit_final_hash; chain is not bound to the manifest",
            warning=True,
        )
    return CheckResult(
        "Audit Chain", True,
        f"{len(entries)} entries verified, chain intact and bound to manifest"
    )


def _load_pem_certificates(path: str) -> list:
    from cryptography import x509

    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificates(handle.read())


_EC_SIG_HASH = {
    "sha1_ecdsa": "sha1", "sha224_ecdsa": "sha224", "sha256_ecdsa": "sha256",
    "sha384_ecdsa": "sha384", "sha512_ecdsa": "sha512",
}
_RSA_SIG_HASH = {
    "sha1_rsa": "sha1", "sha224_rsa": "sha224", "sha256_rsa": "sha256",
    "sha384_rsa": "sha384", "sha512_rsa": "sha512",
}


def _authority_name(cert) -> str:
    """The organization a TSA certificate names (O), else its common name: "DigiCert, Inc."."""
    from cryptography.x509.oid import NameOID

    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        values = cert.subject.get_attributes_for_oid(oid)
        if values and str(values[0].value).strip():
            return str(values[0].value).strip()
    return cert.subject.rfc4514_string()


def _null_params(algorithm) -> bool:
    from asn1crypto import core

    return isinstance(algorithm["parameters"], (core.Null, core.Void))


def _token_structure_problem(signed_data, signer) -> str | None:
    """The first unsigned SignedData/SignerInfo field not in its only valid form, or None."""
    if signed_data["version"].native != "v3":
        return "SignedData version is not 3"
    if [a.dump() for a in signed_data["digest_algorithms"]] != [signer["digest_algorithm"].dump()]:
        return "SignedData digest algorithms differ from the signer's"
    sid_version = {"issuer_and_serial_number": "v1", "subject_key_identifier": "v3"}
    if signer["version"].native != sid_version.get(signer["sid"].name):
        return "SignerInfo version does not match its signer identifier"
    if signer["digest_algorithm"]["algorithm"].native not in {"sha256", "sha384", "sha512"} \
            or not _null_params(signer["digest_algorithm"]):
        return "unsupported or malformed digest algorithm"
    sig_alg = signer["signature_algorithm"]["algorithm"].native
    known = {"rsassa_pkcs1v15", *_RSA_SIG_HASH, *_EC_SIG_HASH}
    if sig_alg != "rsassa_pss" and (sig_alg not in known or (
            sig_alg not in _EC_SIG_HASH and not _null_params(signer["signature_algorithm"]))):
        return "unsupported or malformed signature algorithm"
    for choice in signed_data["certificates"] or []:
        if choice.name != "certificate":
            return "an embedded certificate is not an X.509 certificate"
        if choice.chosen["signature_value"].contents[:1] != b"\x00":
            return "an embedded certificate's signature has padding bits"
    return None


def verify_timestamp_token(token_der: bytes, expected_imprint: bytes, anchors: list | None = None):
    """Cryptographically verify an RFC3161 TimeStampToken.

    Checks: SignedData/TSTInfo structure, message imprint, signed-attribute
    message digest, the TSA's CMS signature, the signer certificate's
    timeStamping EKU and validity at genTime, and - when anchors are given -
    a certificate path from the signer to a trust anchor.

    Returns (ok, detail, info) where info has gen_time / tsa / authority / anchored.
    """
    from asn1crypto import cms, tsp
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID

    info: dict = {"anchored": False}
    content_info = cms.ContentInfo.load(token_der)
    if content_info["content_type"].native != "signed_data":
        return False, "token is not CMS SignedData", info
    signed_data = content_info["content"]
    encap = signed_data["encap_content_info"]
    if encap["content_type"].native != "tst_info":
        return False, "token does not encapsulate a TSTInfo", info
    tst_der = encap["content"].contents
    tst_info = tsp.TSTInfo.load(tst_der)
    info["gen_time"] = tst_info["gen_time"].native
    tsa_name = tst_info["tsa"]
    info["tsa"] = None
    if tsa_name.native:
        info["tsa"] = (
            tsa_name.chosen.human_friendly
            if tsa_name.name == "directory_name"
            else str(tsa_name.native)
        )

    imprint = tst_info["message_imprint"]
    if imprint["hash_algorithm"]["algorithm"].native != "sha256":
        return False, "message imprint is not SHA-256", info
    if imprint["hashed_message"].native != expected_imprint:
        return False, "message imprint does not match the timestamped hash", info

    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) != 1:
        return False, f"expected exactly one SignerInfo, found {len(signer_infos)}", info
    signer = signer_infos[0]
    digest_name = signer["digest_algorithm"]["algorithm"].native
    # Fields outside the TSA's signature: held to the one form RFC 3161/5652 allows, so a
    # changed byte there fails instead of being read past.
    structure = _token_structure_problem(signed_data, signer)
    if structure:
        return False, f"token structure is not valid: {structure}", info
    signed_attrs = signer["signed_attrs"]
    if not signed_attrs:
        return False, "SignerInfo has no signed attributes", info
    message_digest = None
    content_type = None
    for attr in signed_attrs:
        if attr["type"].native == "message_digest":
            message_digest = attr["values"][0].native
        elif attr["type"].native == "content_type":
            content_type = attr["values"][0].native
    if content_type != "tst_info":
        return False, "signed content-type attribute is not id-ct-TSTInfo", info
    if message_digest != hashlib.new(digest_name, tst_der).digest():
        return False, "signed message-digest attribute does not match TSTInfo", info

    certificates = [c.chosen for c in (signed_data["certificates"] or []) if c.name == "certificate"]
    anchor_certs = list(anchors or [])
    sid = signer["sid"]

    def matches_sid(cert) -> bool:
        if sid.name == "issuer_and_serial_number":
            return (
                cert.issuer == sid.chosen["issuer"]
                and cert.serial_number == sid.chosen["serial_number"].native
            )
        return cert.key_identifier == sid.chosen.native

    signer_asn1 = next((c for c in certificates if matches_sid(c)), None)
    if signer_asn1 is None:
        return False, "TSA signer certificate is not embedded in the token", info
    signer_cert = x509.load_der_x509_certificate(signer_asn1.dump())
    embedded = [x509.load_der_x509_certificate(c.dump()) for c in certificates]

    signed_bytes = b"\x31" + signed_attrs.dump()[1:]  # [0] IMPLICIT -> SET OF for signing
    signature = signer["signature"].native
    sig_alg = signer["signature_algorithm"]["algorithm"].native
    public_key = signer_cert.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            if sig_alg == "rsassa_pss":
                params = signer["signature_algorithm"]["parameters"]
                pss_hash = getattr(hashes, params["hash_algorithm"]["algorithm"].native.upper())()
                public_key.verify(
                    signature, signed_bytes,
                    padding.PSS(mgf=padding.MGF1(pss_hash), salt_length=params["salt_length"].native),
                    pss_hash,
                )
            else:
                hash_name = _RSA_SIG_HASH.get(sig_alg, digest_name)
                public_key.verify(
                    signature, signed_bytes, padding.PKCS1v15(), getattr(hashes, hash_name.upper())()
                )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            hash_name = _EC_SIG_HASH.get(sig_alg, digest_name)
            public_key.verify(signature, signed_bytes, ec.ECDSA(getattr(hashes, hash_name.upper())()))
        else:
            return False, f"unsupported TSA key type {type(public_key).__name__}", info
    except InvalidSignature:
        return False, "TSA signature is INVALID", info

    try:
        eku = signer_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False, "TSA certificate lacks the timeStamping extended key usage", info
    if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
        return False, "TSA certificate is not authorised for timeStamping", info
    gen_time = info["gen_time"]
    if not (signer_cert.not_valid_before_utc <= gen_time <= signer_cert.not_valid_after_utc):
        return False, "genTime is outside the TSA certificate validity period", info
    info["tsa"] = info["tsa"] or signer_cert.subject.rfc4514_string()
    # Named from the certificate that signed the token, not from timestamps.json (unsigned).
    info["authority"] = _authority_name(signer_cert)

    pool = embedded + anchor_certs
    current, chain = signer_cert, [signer_cert]
    for _depth in range(8):
        if any(current == anchor for anchor in anchor_certs):
            info["anchored"] = True
            break
        issuer = None
        for candidate in pool:
            if candidate.subject != current.issuer or candidate == current:
                continue
            try:
                current.verify_directly_issued_by(candidate)
            except Exception:
                continue
            issuer = candidate
            break
        if issuer is None:
            break
        current = issuer
        chain.append(current)
    if anchor_certs and not info["anchored"]:
        return False, "TSA certificate does not chain to a supplied trust anchor", info
    # The token's certificate set is outside the TSA's signature: a copy there that is not a
    # link of the verified chain (one changed byte in an embedded root, say) is a changed token.
    if any(not any(cert == link for link in chain) for cert in embedded):
        return False, "a certificate embedded in the token is not part of its verified chain " \
            "(changed or foreign)", info
    return True, "signature valid", info


def _merkle_leaf(entry_hash_hex: str) -> bytes:
    data = bytes.fromhex(entry_hash_hex)
    if len(data) != 32:
        raise ValueError("entry hash is not 32 bytes")
    return hashlib.sha256(b"\x00" + data).digest()


def merkle_root_from_path(entry_hash_hex: str, path: list) -> bytes:
    """Fold a sentinel-merkle-v1 inclusion path (leaf = H(0x00||h), node = H(0x01||l||r))."""
    current = _merkle_leaf(entry_hash_hex)
    for step in path:
        if not isinstance(step, dict):
            raise ValueError("Merkle path step is not an object")
        sibling = bytes.fromhex(str(step.get("hash", "")))
        if len(sibling) != 32:
            raise ValueError("Merkle path hash is not 32 bytes")
        if step.get("position") == "left":
            current = hashlib.sha256(b"\x01" + sibling + current).digest()
        elif step.get("position") == "right":
            current = hashlib.sha256(b"\x01" + current + sibling).digest()
        else:
            raise ValueError(f"unknown Merkle path position {step.get('position')!r}")
    return current


# Anchoring runs every few minutes, so an entry's external timestamp follows it closely.
# More than this means a long outage or a date that was moved back.
MAX_PROOF_DELAY = timedelta(hours=48)
PROOF_CLOCK_SKEW = timedelta(minutes=10)


def _claimed_moment(entry: dict) -> datetime | None:
    """The time an audit entry says it was written, as an aware datetime."""
    claimed = str((entry.get("full_entry") or entry).get("timestamp_utc") or "")
    if not claimed:
        return None
    moment = datetime.fromisoformat(claimed.replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _record_proof_delay(entry: dict, info: dict, delays: list[timedelta]) -> None:
    """How long after an entry's claimed time the external timestamp was issued."""
    moment = _claimed_moment(entry)
    proven = info.get("gen_time")
    if moment is None or proven is None:
        return
    delays.append(proven - moment)


def _record_capture_proof(
    entry: dict, info: dict, captured: list[tuple[datetime, str, timedelta]]
) -> None:
    """A proven entry with a captured file's SHA-256 (CAPTURED for the page's files, CREATED for
    the request's text): when the outside timestamp saw it, by whom, how late."""
    full = entry.get("full_entry") or entry
    moment = _claimed_moment(entry)
    action = entry.get("action") or full.get("action")
    details = full.get("details") if isinstance(full.get("details"), dict) else {}
    holds_file = action == "CAPTURED" or (action == "CREATED" and details.get("evidence_id")
                                          and details.get("sha256"))
    if not holds_file or moment is None or info.get("gen_time") is None:
        return
    captured.append((info["gen_time"], str(info.get("tsa") or "?"), info["gen_time"] - moment))


def _duration(delta: timedelta) -> str:
    seconds = max(0, round(delta.total_seconds()))
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{round(seconds / 60)} min"
    return f"{round(seconds / 3600)} h"


def capture_time_note(captured: list[tuple[datetime, str, timedelta]]) -> str | None:
    """When an outside authority saw the captured files' fingerprints.

    Each CAPTURED audit entry records one stored file's SHA-256, and the issuer anchors new
    entries within minutes. So this proves the capture time itself; the package timestamps
    only prove that the pack existed when it was exported, which can be much later.
    """
    if not captured:
        return None
    latest = max(captured, key=lambda item: item[0])
    slowest = max(item[2] for item in captured)
    return (
        f"capture time: the fingerprints of {len(captured)} captured file(s) were timestamped by "
        f"{latest[1]} by {latest[0]:%Y-%m-%d %H:%M:%S} UTC, at most {_duration(slowest)} after "
        "the times the capture recorded"
    )


def _stamp(subject: str, info: dict) -> dict:
    """One verified time stamp: what it covers, the authority that signed it, and when."""
    return {
        "subject": subject,
        "authority": str(info.get("authority") or info.get("tsa") or "an unnamed authority"),
        "gen_time": info.get("gen_time"),
    }


# What each kind of stamp covers, in the order a reader needs them.
TIME_SUBJECTS = {
    "casepack_payload_hash": "The pack's signed contents",
    "audit_chain_final_hash": "The audit chain (its last entry)",
    "audit_entries": "The capture's audit entries (stamped in batches)",
}
TIME_MEANING = (
    "A time stamp proves only that the stamped data existed no later than the time shown. "
    "It does not prove when the page was published, who published it, or that it is true."
)


def _utc(moment) -> str:
    return f"{moment:%Y-%m-%d %H:%M:%S} UTC" if moment else "time not stated"


def _authorities(stamps: list[dict]) -> str:
    """"2 authorities: DigiCert, Inc. (2026-11-16 10:00:01 UTC); Sectigo Limited (...)"."""
    times: dict[str, list] = {}
    for stamp in stamps:
        times.setdefault(stamp["authority"], []).append(stamp["gen_time"])
    parts = []
    for authority, moments in times.items():
        known = sorted(moment for moment in moments if moment)
        when = _utc(known[0] if known else None)
        if len(known) > 1 and known[-1] != known[0]:
            when = f"{_utc(known[0])} to {_utc(known[-1])}"
        parts.append(f"{authority} ({when})")
    count = len(times)
    return f"{count} authorit{'y' if count == 1 else 'ies'}: " + "; ".join(parts)


def time_evidence_lines(facts: dict) -> list[str]:
    """Per covered part, which authorities stamped it: only what the verified tokens show."""
    stamps = facts.get("stamps") or []
    lines = []
    for subject, label in TIME_SUBJECTS.items():
        chosen = [stamp for stamp in stamps if stamp["subject"] == subject]
        if chosen:
            lines.append(f"{label}: stamped by {_authorities(chosen)}")
    legacy = [stamp for stamp in stamps if stamp["subject"] not in TIME_SUBJECTS]
    if legacy:
        lines.append("Older stamps not bound to the signed contents: stamped by "
                     + _authorities(legacy))
    return lines


def _anchor_line(facts: dict) -> str:
    if facts.get("anchors_supplied"):
        return "Every authority above chains to the trust anchors you supplied."
    return ("No trust anchors were supplied (--trust-anchors), so these names are as the tokens' "
            "own certificates state them: they are not authenticated.")


def check_time_evidence(timestamps: CheckResult) -> CheckResult | None:
    """Which authorities stamped this pack, in plain words; None when timestamps failed."""
    if not timestamps.passed:
        return None
    lines = time_evidence_lines(timestamps.facts) or [
        "No verified time stamp in this pack (accepted by --allow-no-timestamps)."
    ]
    return CheckResult("Time Evidence", True,
                       "\n".join([*lines, _anchor_line(timestamps.facts), TIME_MEANING]))


def check_audit_entry_timestamps(
    extract_dir: str, anchors: list | None, stamps: list | None = None
):
    """Verify per-entry audit timestamp proofs in audit_chain.json.

    Returns (verified_entries, total_entries, failures, notes); each verified token is added
    to ``stamps`` when given (who stamped, when). Two proof forms:
    a batch anchor (``timestamp_proof`` + ``timestamp_anchors``: the entry hash
    folds up its Merkle path to a root that a verified RFC3161 token covers) and
    the legacy per-entry ``timestamp_token_base64`` whose imprint is the entry
    hash. Entries without a proof are reported, not failed: the worker anchors
    on a schedule and the package-level timestamp still covers them.
    """
    chain_path = os.path.join(extract_dir, "audit_chain.json")
    if not os.path.exists(chain_path):
        return 0, 0, [], []  # case packages carry audit chains inside each event package
    try:
        chain = _load_json(chain_path)
    except Exception as e:
        return 0, 0, [f"audit timestamps: cannot read audit_chain.json: {e}"], []
    entries = chain.get("entries", []) if isinstance(chain, dict) else []
    anchors_section = chain.get("timestamp_anchors") if isinstance(chain, dict) else None
    anchors_section = anchors_section if isinstance(anchors_section, dict) else {}
    failures: list[str] = []
    notes: list[str] = []
    batch_results: dict[str, tuple[bool, str, dict]] = {}
    delays: list[timedelta] = []
    captured: list[tuple[datetime, str, timedelta]] = []
    verified = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        seq = entry.get("sequence")
        entry_hash = str(entry.get("entry_hash") or "")
        proof = entry.get("timestamp_proof")
        legacy = entry.get("timestamp_token_base64")
        try:
            if proof is not None:
                if not isinstance(proof, dict):
                    raise ValueError("timestamp_proof is not an object")
                batch_id = str(proof.get("batch_id") or "")
                batch = anchors_section.get(batch_id)
                if not isinstance(batch, dict):
                    raise ValueError(f"anchor batch {batch_id or '?'} is missing")
                if batch.get("tree_alg") != "sentinel-merkle-v1":
                    raise ValueError(f"unsupported tree algorithm {batch.get('tree_alg')!r}")
                root_hex = str(batch.get("merkle_root") or "").lower()
                if merkle_root_from_path(entry_hash, proof.get("path") or []).hex() != root_hex:
                    raise ValueError("Merkle path does not lead to the timestamped root")
                if batch_id not in batch_results:
                    token_der = base64.b64decode(str(batch.get("token_base64") or ""), validate=True)
                    batch_results[batch_id] = verify_timestamp_token(
                        token_der, bytes.fromhex(root_hex), anchors
                    )
                    if batch_results[batch_id][0] and stamps is not None:
                        stamps.append(_stamp("audit_entries", batch_results[batch_id][2]))
                ok, detail, info = batch_results[batch_id]
                if not ok:
                    raise ValueError(f"anchor batch token: {detail}")
                verified += 1
                _record_proof_delay(entry, info, delays)
                _record_capture_proof(entry, info, captured)
            elif legacy:
                token_der = base64.b64decode(str(legacy), validate=True)
                ok, detail, info = verify_timestamp_token(
                    token_der, bytes.fromhex(entry_hash), anchors
                )
                if not ok:
                    raise ValueError(f"per-entry token: {detail}")
                if stamps is not None:
                    stamps.append(_stamp("audit_entries", info))
                verified += 1
                _record_proof_delay(entry, info, delays)
                _record_capture_proof(entry, info, captured)
        except Exception as e:
            failures.append(f"audit entry seq {seq}: {e}")
    unproven = len(entries) - verified - len(failures)
    if entries:
        notes.append(
            f"audit entries: {verified}/{len(entries)} carry a verified RFC3161 proof"
            + (f" ({len(batch_results)} batch anchor(s))" if batch_results else "")
        )
    capture_note = capture_time_note(captured)
    if capture_note:
        notes.append(capture_note)
    if unproven > 0:
        notes.append(
            f"WARNING: {unproven} of {len(entries)} audit entries have no external timestamp, "
            "so their recorded time is only the issuer's own statement"
        )
    if delays and max(delays) > MAX_PROOF_DELAY:
        notes.append(
            f"WARNING: an audit entry claims a time {max(delays).days} day(s) before its external "
            "timestamp. The date of the capture is not proven: the external time is the earliest "
            "date this package can prove"
        )
    if delays and min(delays) < -PROOF_CLOCK_SKEW:
        failures.append(
            "an audit entry claims a time after the external timestamp that covers it"
        )
    return verified, len(entries), failures, notes


def check_rfc3161_tokens(
    extract_dir: str,
    trust_anchors: str | None = None,
    allow_no_timestamps: bool = False,
) -> CheckResult:
    """Verify RFC3161 timestamp tokens and bind them to signed package content."""
    name = "RFC3161 Timestamps"
    timestamps_path = os.path.join(extract_dir, "timestamps.json")
    tokens = []
    if os.path.exists(timestamps_path):
        try:
            ts_data = _load_json(timestamps_path)
        except Exception as e:
            return CheckResult(name, False, f"Cannot read timestamps.json: {e}", exit_code=1)
        tokens = ts_data.get("tokens", []) if isinstance(ts_data, dict) else []
    if not isinstance(tokens, list) or not all(isinstance(t, dict) for t in tokens):
        return CheckResult(name, False, "timestamps.json tokens must be a list of objects",
                           exit_code=4)

    # Tokens are added after signing, so the signature does not cover timestamps.json or
    # timestamp_tokens/: a file there that timestamps.json does not list would travel with the
    # pack unchecked by anything.
    listed = [PurePosixPath(str(t.get("token_file") or "").replace("\\", "/")).as_posix()
              for t in tokens]
    unlisted = []
    for root, _dirs, files in os.walk(os.path.join(extract_dir, "timestamp_tokens")):
        for filename in files:
            rel = os.path.relpath(os.path.join(root, filename), extract_dir).replace(os.sep, "/")
            if rel not in listed:
                unlisted.append(rel)
    if unlisted:
        return CheckResult(
            name, False,
            "Files under timestamp_tokens/ that timestamps.json does not list: "
            + ", ".join(sorted(unlisted)[:10]),
            exit_code=2,
        )

    try:
        import asn1crypto  # noqa: F401
        import cryptography  # noqa: F401
    except ImportError:
        return CheckResult(
            name, False,
            "The 'asn1crypto' and 'cryptography' packages are required to verify timestamps",
            exit_code=1,
        )

    anchors = None
    if trust_anchors:
        try:
            anchors = _load_pem_certificates(trust_anchors)
        except Exception as e:
            return CheckResult(name, False, f"Cannot load trust anchors: {e}", exit_code=1)

    # Audit-entry proofs are checked even when the package-level token is absent:
    # a proof that is present must be valid.
    stamps: list[dict] = []
    facts = {"stamps": stamps, "anchors_supplied": anchors is not None}
    _entry_verified, _entry_total, entry_failures, entry_notes = check_audit_entry_timestamps(
        extract_dir, anchors, stamps
    )
    if entry_failures:
        return CheckResult(
            name, False,
            f"{len(entry_failures)} audit timestamp failure(s):\n" + "\n".join(entry_failures),
            exit_code=4,
        )

    entry_warning = any(note.startswith("WARNING") for note in entry_notes)
    if not tokens:
        if allow_no_timestamps:
            return CheckResult(
                name, True,
                "WARNING: no package-level RFC3161 timestamp in bundle (allowed by "
                "--allow-no-timestamps)" + "".join("\n" + note for note in entry_notes),
                warning=True, facts=facts,
            )
        return CheckResult(
            name, False,
            "No RFC3161 timestamp tokens in bundle. Use --allow-no-timestamps to accept.",
            exit_code=4,
        )

    try:
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read manifest: {e}", exit_code=1)
    signature = manifest.get("signature") if isinstance(manifest.get("signature"), dict) else {}
    bound_values = {
        "audit_chain_final_hash": manifest.get("audit_final_hash"),
        "casepack_payload_hash": signature.get("payload_hash_hex")
        or _compute_casepack_payload_hash(extract_dir, manifest),
    }

    verified = 0
    bound = 0
    failures = []
    notes = list(entry_notes)
    for token_info in tokens:
        subject = token_info.get("subject", "unknown")
        sha256_hex = str(token_info.get("sha256_hex") or "").lower()
        token_file = str(token_info.get("token_file") or "")
        normalized = PurePosixPath(token_file.replace("\\", "/"))
        if not token_file or normalized.is_absolute() or ".." in normalized.parts \
                or normalized.parts[:1] != ("timestamp_tokens",):
            failures.append(f"{subject}: invalid token_file path")
            continue
        if listed.count(normalized.as_posix()) > 1:
            failures.append(f"{subject}: {token_file} is listed more than once")
            continue
        token_path = os.path.join(extract_dir, *normalized.parts)
        if not os.path.isfile(token_path):
            failures.append(f"{subject}: token file missing ({token_file})")
            continue
        if len(sha256_hex) != 64:
            failures.append(f"{subject}: no valid sha256_hex in timestamps.json")
            continue

        if subject in bound_values:
            expected = bound_values[subject]
            if not expected or sha256_hex != str(expected).lower():
                failures.append(f"{subject}: timestamped hash does not match the signed package")
                continue
        else:
            notes.append(f"{subject}: legacy subject, not bound to signed content")

        with open(token_path, "rb") as f:
            token_der = f.read()
        try:
            ok, detail, info = verify_timestamp_token(token_der, bytes.fromhex(sha256_hex), anchors)
        except Exception as e:
            # A changed length byte can make the parser's message a 160-digit number: cut it.
            failures.append(f"{subject}: the token is damaged and cannot be read "
                            f"({type(e).__name__}: {str(e)[:80]})")
            continue
        if not ok:
            failures.append(f"{subject}: {detail}")
            continue
        verified += 1
        if subject in bound_values:
            bound += 1
        stamps.append(_stamp(subject, info))
        notes.append(f"{subject}: {info.get('gen_time')} by {info.get('tsa')}")

    if failures:
        return CheckResult(
            name, False,
            f"{len(failures)} failure(s):\n" + "\n".join(failures),
            exit_code=4
        )
    if bound == 0 and not allow_no_timestamps:
        return CheckResult(
            name, False,
            "No timestamp is bound to the signed package (audit_chain_final_hash or "
            "casepack_payload_hash)\n" + "\n".join(notes),
            exit_code=4,
        )
    detail = f"{verified} token(s) cryptographically verified, {bound} bound to signed content"
    if notes:
        detail += "\n" + "\n".join(notes)
    if anchors is None:
        return CheckResult(
            name, True,
            detail + "\nWARNING: TSA certificate not anchored; supply --trust-anchors to "
            "authenticate the timestamp authority",
            warning=True, facts=facts,
        )
    return CheckResult(
        name, True, detail + "\nTSA certificate chains to a supplied trust anchor",
        warning=entry_warning, facts=facts,
    )


OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN_ATTESTATION = bytes.fromhex("0588960d73d71901")
OTS_MAX_DEPTH = 256


class _OtsReader:
    def __init__(self, data: bytes):
        self.data = data
        self.at = 0

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise ValueError("proof ends early")
        chunk = self.data[self.at : self.at + count]
        self.at += count
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def varuint(self) -> int:
        value, shift = 0, 0
        while True:
            current = self.byte()
            value |= (current & 0x7F) << shift
            if not current & 0x80:
                return value
            shift += 7

    def varbytes(self) -> bytes:
        return self.take(self.varuint())


def _ots_apply(tag: int, reader: _OtsReader, message: bytes) -> bytes:
    if tag == 0x08:
        return hashlib.sha256(message).digest()
    if tag == 0x02:
        return hashlib.sha1(message).digest()  # noqa: S324 - part of the proof format
    if tag == 0x03:
        return hashlib.new("ripemd160", message).digest()
    if tag == 0xF0:
        return message + reader.varbytes()
    if tag == 0xF1:
        return reader.varbytes() + message
    if tag == 0xF2:
        return message[::-1]
    if tag == 0xF3:
        return message.hex().encode("ascii")
    raise ValueError(f"unknown proof operation {tag:#x}")


def _ots_walk(reader: _OtsReader, message: bytes, blocks: list, depth: int = 0) -> None:
    if depth > OTS_MAX_DEPTH:
        raise ValueError("proof is nested too deeply")

    def step(tag: int) -> None:
        if tag == 0x00:
            kind = reader.take(8)
            payload = reader.varbytes()
            if kind == OTS_BITCOIN_ATTESTATION:
                blocks.append((_OtsReader(payload).varuint(), message[::-1].hex()))
            return
        _ots_walk(reader, _ots_apply(tag, reader, message), blocks, depth + 1)

    tag = reader.byte()
    while tag == 0xFF:
        step(reader.byte())
        tag = reader.byte()
    step(tag)


def parse_bitcoin_proof(proof: bytes) -> tuple[bytes, list[tuple[int, str]]]:
    """An OpenTimestamps proof: the hash it covers, and each (block height, merkle root) it reaches."""
    reader = _OtsReader(proof)
    if reader.take(len(OTS_MAGIC)) != OTS_MAGIC:
        raise ValueError("not an OpenTimestamps proof")
    if reader.varuint() != 1:
        raise ValueError("unknown proof version")
    if reader.byte() != 0x08:
        raise ValueError("proof does not cover a SHA-256 hash")
    digest = reader.take(32)
    blocks: list[tuple[int, str]] = []
    _ots_walk(reader, digest, blocks)
    return digest, blocks


def check_bitcoin_proofs(extract_dir: str) -> CheckResult:
    """Each proof must cover exactly the public checkpoint in this package.

    A block is not contacted offline: the merkle root is printed so that anyone can compare
    it with that block on any Bitcoin node or explorer.
    """
    name = "Bitcoin Anchor"
    chain_path = os.path.join(extract_dir, "audit_chain.json")
    if not os.path.exists(chain_path):
        return CheckResult(name, True, "not applicable (no audit_chain.json)")
    try:
        chain = _load_json(chain_path)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read inputs: {e}", exit_code=1)
    proofs = chain.get("bitcoin_proofs") if isinstance(chain, dict) else None
    if not proofs:
        return CheckResult(name, True, "no Bitcoin proof in this package")
    records = {str(r.get("sequence")): r for r in chain.get("public_checkpoints") or []}
    failures, notes = [], []
    for sequence, encoded in sorted(proofs.items()):
        record = records.get(str(sequence))
        if record is None:
            failures.append(f"checkpoint {sequence}: proof without its checkpoint")
            continue
        published = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
        try:
            digest, blocks = parse_bitcoin_proof(base64.b64decode(str(encoded), validate=True))
        except Exception as e:
            failures.append(f"checkpoint {sequence}: unreadable proof: {e}")
            continue
        if digest != hashlib.sha256(published).digest():
            failures.append(f"checkpoint {sequence}: proof covers a different document")
            continue
        if not blocks:
            notes.append(f"checkpoint {sequence}: proof not yet confirmed in a block")
        for height, root in sorted(set(blocks)):
            notes.append(f"checkpoint {sequence}: Bitcoin block {height}, merkle root {root}")
    if failures:
        return CheckResult(
            name, False, f"{len(failures)} problem(s):\n" + "\n".join(failures), exit_code=3
        )
    return CheckResult(
        name, True,
        "\n".join(notes) + "\nCompare each merkle root with that block on any Bitcoin explorer",
    )


CHECKPOINT_FORMAT = "sentinel-audit-checkpoint/1"
CHECKPOINT_LIST_FORMAT = "sentinel-audit-checkpoints/1"


def _checkpoint_bytes(document: dict) -> bytes:
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _load_anchor_file(trust_anchors: str | None):
    return _load_pem_certificates(trust_anchors) if trust_anchors else None


def verify_checkpoint_record(record, trusted_keys: set[str], anchors, key_states=None):
    """One public audit checkpoint: digest, issuer signature and RFC3161 token.

    The issuer signs the 32-byte SHA-256 digest of the canonical document and the
    TSA timestamps the same digest. Returns (ok, detail, document, warning).

    A checkpoint signed by a key the reader marked compromised (``key_states``) is accepted
    only when its token chains to the trust anchors and is older than the compromise, the rule
    for Case Packs; otherwise the detail starts with "KEY_COMPROMISED".
    """
    ok, detail, document, warn, _info = _checkpoint_core(record, trusted_keys, anchors, key_states)
    return ok, detail, document, warn


def _checkpoint_core(record, trusted_keys: set[str], anchors, key_states=None):
    """verify_checkpoint_record, also returning the token's facts (gen_time, authority)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(record, dict) or not isinstance(record.get("document"), dict):
        return False, "malformed checkpoint record", None, False, {}
    document = record["document"]
    if document.get("format") != CHECKPOINT_FORMAT:
        return False, f"unsupported format {document.get('format')!r}", None, False, {}
    digest = hashlib.sha256(_checkpoint_bytes(document)).digest()
    if digest.hex() != str(record.get("digest_sha256") or "").lower():
        return False, "digest does not match the document", None, False, {}
    key_hex = _normalize_key_hex(str(record.get("public_key_hex") or ""))
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
            bytes.fromhex(str(record.get("signature_hex") or "")), digest
        )
    except Exception:
        return False, "issuer signature is invalid", None, False, {}
    if trusted_keys and key_hex not in trusted_keys:
        return False, f"signed by untrusted key {key_hex[:16]}...", None, False, {}
    try:
        token_der = base64.b64decode(str(record.get("timestamp_token_base64") or ""), validate=True)
    except Exception:
        return False, "timestamp token is not valid base64", None, False, {}
    ok, detail, info = verify_timestamp_token(token_der, digest, anchors)
    if not ok:
        return False, f"timestamp: {detail}", None, False, {}
    info = info if isinstance(info, dict) else {}
    when = info.get("gen_time")
    state = (key_states or {}).get(key_hex)
    if state and state.get("status") == "compromised":
        since = state["since"]
        reported = f"KEY_COMPROMISED: signed by key {key_hex[:16]}..., reported compromised since {_utc(since)}"
        if anchors is None or not info.get("anchored"):
            return False, (f"{reported}; its time stamp was not verified against trust anchors "
                           "(--trust-anchors), so nothing shows it is older"), None, False, info
        if when is None or when >= since:
            return False, (f"{reported}; its time stamp ({_utc(when)}) is not before that"), \
                None, False, info
        detail = (f"signed and timestamped at {when}, before key {key_hex[:16]}... was reported "
                  f"compromised ({_utc(since)})")
        return True, detail, document, not trusted_keys, info
    detail = f"signed and timestamped{f' at {when}' if when else ''}"
    return True, detail, document, not trusted_keys, info


def _checkpoint_failure_status(failures: list[str]) -> str:
    return "KEY_COMPROMISED" if any("KEY_COMPROMISED" in line for line in failures) else ""


def check_public_checkpoints(
    extract_dir: str, trusted_keys: set[str], trust_anchors: str | None = None,
    key_states: dict | None = None,
) -> CheckResult:
    """Every audit anchor batch that cites a public checkpoint is listed in it, unchanged."""
    name = "Public Audit Checkpoints"
    chain_path = os.path.join(extract_dir, "audit_chain.json")
    if not os.path.exists(chain_path):
        return CheckResult(name, True, "not applicable (no audit_chain.json)")
    try:
        chain = _load_json(chain_path)
        anchors = _load_anchor_file(trust_anchors)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read inputs: {e}", exit_code=1)
    batches = chain.get("timestamp_anchors") if isinstance(chain, dict) else None
    batches = batches if isinstance(batches, dict) else {}
    records = chain.get("public_checkpoints") if isinstance(chain, dict) else None
    records = records if isinstance(records, list) else []
    if not batches:
        return CheckResult(name, True, "no audit anchor batches in this package")

    failures: list[str] = []
    documents: dict[int, dict] = {}
    unpinned = False
    for record in records:
        ok, detail, document, warn = verify_checkpoint_record(
            record, trusted_keys, anchors, key_states
        )
        if not ok:
            seq = record.get("sequence") if isinstance(record, dict) else "?"
            failures.append(f"checkpoint {seq}: {detail}")
            continue
        documents[int(document.get("sequence"))] = document
        unpinned = unpinned or warn
    published, pending = 0, []
    for batch_id, batch in batches.items():
        sequence = batch.get("checkpoint_sequence") if isinstance(batch, dict) else None
        if sequence is None:
            pending.append(batch)
            continue
        document = documents.get(sequence)
        if document is None:
            failures.append(f"batch {batch_id}: checkpoint {sequence} is missing or invalid")
            continue
        listed = next(
            (b for b in document.get("batches", []) if isinstance(b, dict)
             and b.get("batch_id") == batch_id),
            None,
        )
        try:
            token_sha = hashlib.sha256(
                base64.b64decode(str(batch.get("token_base64") or ""), validate=True)
            ).hexdigest()
        except Exception:
            token_sha = None
        if (
            listed is None
            or listed.get("merkle_root") != batch.get("merkle_root")
            or listed.get("leaf_count") != batch.get("leaf_count")
            or listed.get("timestamp_token_sha256") != token_sha
        ):
            failures.append(f"batch {batch_id}: differs from public checkpoint {sequence}")
            continue
        published += 1
    if failures:
        return CheckResult(
            name, False, f"{len(failures)} problem(s):\n" + "\n".join(failures), exit_code=3,
            status=_checkpoint_failure_status(failures),
        )
    detail = (
        f"{published}/{len(batches)} audit anchor batch(es) listed in signed, timestamped "
        f"public checkpoint(s) {', '.join(f'#{n}' for n in sorted(documents)) or '-'}"
    )
    # A checkpoint is published once a day and lists every batch anchored before it. A batch
    # anchored after the newest checkpoint in the pack (the pack's own export, the day's last
    # actions) is in none yet by design: said as information. A batch the pack shows as older
    # than one of its checkpoints, or whose time cannot be read, should have been listed there:
    # that stays a warning.
    issued = [moment for d in documents.values() if (moment := _utc_moment(d.get("issued_at")))]
    newest = max(issued) if issued else None
    # A token's genTime is often whole seconds: a batch stamped within the checkpoint's second
    # is not taken for an older one.
    overdue = [batch for batch in pending
               if (anchored := _anchor_batch_time(batch)) is None
               or (newest is not None and anchored < newest - timedelta(seconds=1))]
    if overdue:
        detail += (
            f"\n{len(overdue)} batch(es) anchored before the pack's latest public checkpoint "
            "are not listed in it; compare with the issuer's log at "
            "/.well-known/sentinel-audit-checkpoints.json"
        )
    if len(pending) > len(overdue):
        detail += (
            f"\nNote: {len(pending) - len(overdue)} batch(es) were anchored after the latest "
            "public checkpoint, so they go into the next daily one; this is expected in a new "
            "pack. "
            "Later, compare with the issuer's log at /.well-known/sentinel-audit-checkpoints.json"
        )
    if unpinned:
        detail += "\nWARNING: checkpoint signer not pinned - re-run with --public-key <issuer key>"
    return CheckResult(name, True, detail, warning=bool(overdue) or unpinned)


def _utc_moment(text) -> datetime | None:
    """An ISO 8601 moment as an aware UTC datetime, or None."""
    try:
        moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _anchor_batch_time(batch) -> datetime | None:
    """The genTime of an anchor batch's RFC 3161 token (the token itself is verified by the
    timestamp check), or None when it cannot be read."""
    try:
        from asn1crypto import cms, tsp

        info = cms.ContentInfo.load(base64.b64decode(str(batch.get("token_base64") or ""),
                                                     validate=True))
        tst = tsp.TSTInfo.load(info["content"]["encap_content_info"]["content"].contents)
        moment = tst["gen_time"].native
    except Exception:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def verify_checkpoint_log(path: str, trusted_keys: set[str], trust_anchors: str | None,
                          key_states: dict | None = None):
    """A downloaded public checkpoint log: every record valid and the chain unbroken.

    Returns (CheckResult, {sequence: digest}).
    """
    name = "Public Audit Checkpoint Log"
    try:
        data = _load_json(path)
        anchors = _load_anchor_file(trust_anchors)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read inputs: {e}", exit_code=1), {}
    if not isinstance(data, dict) or data.get("format") != CHECKPOINT_LIST_FORMAT:
        return CheckResult(name, False, "not a sentinel-audit-checkpoints/1 file", exit_code=1), {}
    records = [r for r in data.get("checkpoints", []) if isinstance(r, dict)]
    records.sort(key=lambda r: r.get("sequence") or 0)
    if not records:
        return CheckResult(name, True, "the log is empty", warning=True), {}
    failures: list[str] = []
    digests: dict[int, str] = {}
    previous: tuple[int, str] | None = None
    unpinned = False
    last_document = None
    for record in records:
        ok, detail, document, warn = verify_checkpoint_record(
            record, trusted_keys, anchors, key_states
        )
        if not ok:
            failures.append(f"checkpoint {record.get('sequence')}: {detail}")
            previous = None
            continue
        unpinned = unpinned or warn
        sequence = int(document.get("sequence"))
        if previous is not None:
            if sequence != previous[0] + 1:
                failures.append(f"checkpoint {sequence}: gap after {previous[0]}")
            elif document.get("previous_digest_sha256") != previous[1]:
                failures.append(f"checkpoint {sequence}: does not chain to {previous[0]}")
        elif sequence == 1 and document.get("previous_digest_sha256") is not None:
            failures.append("checkpoint 1: must not have a predecessor")
        previous = (sequence, record["digest_sha256"])
        digests[sequence] = record["digest_sha256"]
        last_document = document
    if failures:
        return CheckResult(
            name, False, f"{len(failures)} problem(s):\n" + "\n".join(failures), exit_code=3,
            status=_checkpoint_failure_status(failures),
        ), digests
    first, last = min(digests), max(digests)
    totals = (last_document or {}).get("totals") or {}
    detail = (
        f"{len(digests)} checkpoint(s) #{first}..#{last}, each signed and timestamped, chain "
        f"intact{' (partial log)' if first > 1 else ''}; last issued "
        f"{(last_document or {}).get('issued_at')}, covering {totals.get('entries', '?')} audit "
        f"entries in {totals.get('batches', '?')} batch(es)"
    )
    if unpinned:
        detail += "\nWARNING: checkpoint signer not pinned - re-run with --public-key <issuer key>"
    return CheckResult(name, True, detail, warning=unpinned), digests


RECEIPT_FORMAT = "sentinel-data-receipt/1"
RECEIPT_INCLUSION_FORMAT = "sentinel-receipt-inclusion/1"


def _receipt_items_digest(items: list) -> str:
    lines = sorted(f"{i.get('table')}:{i.get('id')}:{i.get('sha256') or ''}"
                   for i in items if isinstance(i, dict))
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def verify_receipt_file(path: str, trusted_keys: set[str], key_states: dict | None,
                        trust_anchors: str | None, allow_unpinned: bool = False,
                        log_digests: dict[int, str] | None = None) -> CheckResult:
    """A signed data receipt (the issuer's API answer for one receipt, saved as a file).

    Checks the document's SHA-256, the Ed25519 signature over it by a pinned key, the item list
    against items_sha256 when the document lists every item, and - once the receipt was
    published - its inclusion path to the ``receipts`` root of a public checkpoint that is
    itself signed and timestamped (and, with --checkpoints, the same as in the public log). A
    receipt signed by a key reported compromised stands only when that checkpoint's anchored
    stamp is older than the compromise.
    """
    name = "Data Receipt"
    try:
        data = _load_json(path)
        anchors = _load_anchor_file(trust_anchors)
    except Exception as e:
        return CheckResult(name, False, f"Cannot read inputs: {e}", exit_code=1)
    document = data.get("document") if isinstance(data, dict) else None
    if not isinstance(document, dict) or document.get("format") != RECEIPT_FORMAT:
        return CheckResult(name, False, "not a sentinel-data-receipt/1 record", exit_code=1,
                           status="FORMAT_INVALID")
    digest = hashlib.sha256(_checkpoint_bytes(document)).digest()
    lines = [f"Receipt {document.get('receipt_id')} ({document.get('kind')}, "
             f"issued {document.get('issued_at')})"]
    if digest.hex() != str(data.get("document_sha256") or "").lower():
        return CheckResult(name, False, "the receipt document no longer matches its SHA-256",
                           exit_code=2, status="SIGNED_CONTENT_CHANGED")
    if document.get("items_listed") == document.get("items_count"):
        if _receipt_items_digest(document.get("items") or []) != document.get("items_sha256"):
            return CheckResult(name, False, "the item list does not match items_sha256",
                               exit_code=2, status="CONTENT_INCONSISTENT")
        lines.append(f"{document.get('items_count')} item(s), list matches items_sha256")
    else:
        lines.append(f"{document.get('items_listed')} of {document.get('items_count')} item(s) "
                     "listed; items_sha256 covers all of them and cannot be checked here")
    key_hex = _normalize_key_hex(str(data.get("public_key_hex") or ""))
    signature_hex = str(data.get("signature_hex") or "")
    warning = False
    if not signature_hex or not key_hex:
        return CheckResult(name, False, "the receipt is not signed (no key on the issuing server)",
                           exit_code=2, status="UNSIGNED")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
            bytes.fromhex(signature_hex), digest)
    except ImportError:
        return CheckResult(name, False, "The 'cryptography' package is required to verify "
                           "signatures (pip install cryptography)", exit_code=1)
    except Exception:
        return CheckResult(name, False, "INVALID: the receipt signature does not verify",
                           exit_code=2, status="BAD_SIGNATURE")
    if trusted_keys and key_hex not in trusted_keys:
        return CheckResult(name, False, f"UNTRUSTED SIGNER: signed by key {key_hex[:16]}..., "
                           "not one of the pinned keys", exit_code=2, status="WRONG_KEY")
    if not trusted_keys:
        if not allow_unpinned:
            return CheckResult(name, False, f"SIGNER UNKNOWN: signed by key {key_hex[:16]}... "
                               "that came with the receipt; re-run with --public-key <issuer key>",
                               exit_code=6, status="SIGNER_UNKNOWN")
        lines.append("WARNING: signer NOT authenticated (--allow-unpinned-key)")
        warning = True
    lines.append(f"Signed by key {key_hex[:16]}...")

    inclusion = data.get("inclusion")
    compromised = (key_states or {}).get(key_hex, {})
    compromised_since = compromised.get("since") if compromised.get("status") == "compromised" else None
    if not inclusion:
        if compromised_since:
            return CheckResult(name, False, f"KEY_COMPROMISED: signed by key {key_hex[:16]}..., "
                               f"reported compromised since {_utc(compromised_since)}, and not in a "
                               "public checkpoint that shows it is older", exit_code=2,
                               status="KEY_COMPROMISED")
        lines.append("WARNING: not yet in a public checkpoint; fetch the receipt again after the "
                     "next daily checkpoint to prove when it existed")
        return CheckResult(name, True, "\n".join(lines), warning=True)
    if not isinstance(inclusion, dict) or inclusion.get("format") != RECEIPT_INCLUSION_FORMAT:
        return CheckResult(name, False, "unsupported inclusion proof", exit_code=3,
                           status="FORMAT_INVALID")
    record = inclusion.get("checkpoint")
    ok, detail, checkpoint, warn, info = _checkpoint_core(record, trusted_keys, anchors, key_states)
    sequence = record.get("sequence") if isinstance(record, dict) else "?"
    if not ok:
        return CheckResult(name, False, f"checkpoint {sequence}: {detail}", exit_code=3,
                           status=_checkpoint_failure_status([detail]) or "AUDIT_CHAIN_BROKEN")
    sequence = checkpoint.get("sequence")  # the signed number, not the record's label
    committed = checkpoint.get("receipts") if isinstance(checkpoint.get("receipts"), dict) else {}
    try:
        root = merkle_root_from_path(digest.hex(), inclusion.get("path") or []).hex()
    except (ValueError, TypeError):
        root = None
    if inclusion.get("leaf") != digest.hex() or root is None or root != committed.get("root"):
        return CheckResult(name, False, f"the inclusion path does not lead to the receipts root of "
                           f"checkpoint {sequence}: the receipt was not published there",
                           exit_code=3, status="AUDIT_CHAIN_BROKEN")
    if log_digests is not None:
        if sequence not in log_digests:
            lines.append(f"WARNING: checkpoint {sequence} is not in the supplied log")
            warning = True
        elif log_digests[sequence] != str(record.get("digest_sha256") or "").lower():
            return CheckResult(name, False, f"checkpoint {sequence} differs from the public log",
                               exit_code=3, status="AUDIT_CHAIN_BROKEN")
    when = info.get("gen_time")
    if compromised_since:
        if anchors is None or not info.get("anchored") or when is None or when >= compromised_since:
            return CheckResult(name, False, f"KEY_COMPROMISED: signed by key {key_hex[:16]}..., "
                               f"reported compromised since {_utc(compromised_since)}; checkpoint "
                               f"{sequence} does not show it is older", exit_code=2,
                               status="KEY_COMPROMISED")
        lines.append(f"WARNING: the key is reported compromised since {_utc(compromised_since)}; "
                     "this receipt stands because checkpoint "
                     f"{sequence} published it at {_utc(when)}, before that")
        warning = True
    lines.append(f"Published in public checkpoint {sequence} ({detail})")
    if warn:
        lines.append("WARNING: checkpoint signer not pinned - re-run with --public-key <issuer key>")
        warning = True
    return CheckResult(name, True, "\n".join(lines), warning=warning)


def check_pack_against_log(zip_path: str, log_digests: dict[int, str]) -> CheckResult:
    """The checkpoints inside an event Case Pack are the ones in the public log."""
    name = "Case Pack vs Public Log"
    member = f"{repacked_layout(zip_path)[0]}audit_chain.json"
    try:
        with zipfile.ZipFile(zip_path) as archive:
            if member not in archive.namelist():
                return CheckResult(name, True, "not applicable (no audit_chain.json at top level)")
            chain = json.loads(archive.read(member))
    except Exception as e:
        return CheckResult(name, False, f"Cannot read audit_chain.json: {e}", exit_code=1)
    records = chain.get("public_checkpoints") if isinstance(chain, dict) else None
    records = records if isinstance(records, list) else []
    mismatched = []
    missing = []
    for record in records:
        sequence = record.get("sequence") if isinstance(record, dict) else None
        if sequence not in log_digests:
            missing.append(str(sequence))
        elif log_digests[sequence] != str(record.get("digest_sha256") or "").lower():
            mismatched.append(str(sequence))
    if mismatched:
        return CheckResult(
            name, False,
            "checkpoint(s) in the pack differ from the public log: #" + ", #".join(mismatched),
            exit_code=3,
        )
    detail = f"{len(records) - len(missing)} checkpoint(s) in the pack match the public log"
    if missing:
        detail += f"; not in the supplied log: #{', #'.join(missing)}"
    return CheckResult(name, True, detail, warning=bool(missing))


def check_worm_proof(extract_dir: str, allow_no_worm: bool = False) -> CheckResult:
    """Verify worm_proof.json covers every stored evidence item in COMPLIANCE mode."""
    worm_path = os.path.join(extract_dir, "worm_proof.json")
    if not os.path.exists(worm_path):
        if allow_no_worm:
            return CheckResult(
                "WORM Proof", True,
                "WARNING: no worm_proof.json (allowed by --allow-no-worm)",
                warning=True,
            )
        return CheckResult(
            "WORM Proof", False,
            "No worm_proof.json found. Use --allow-no-worm to accept.",
            exit_code=2
        )

    try:
        worm_data = _load_json(worm_path)
        manifest = _load_manifest(extract_dir)
    except Exception as e:
        return CheckResult("WORM Proof", False, f"Cannot read files: {e}", exit_code=1)

    if isinstance(worm_data, list):
        worm_items = worm_data
    elif isinstance(worm_data, dict):
        worm_items = worm_data.get("items", [])
    else:
        return CheckResult("WORM Proof", False, "worm_proof.json must be a list", exit_code=2)

    evidence_map = {
        str(item.get("id")): item
        for item in manifest.get("evidence_items", [])
        if _expects_evidence_file(item)
    }
    if not worm_items and not evidence_map:
        return CheckResult("WORM Proof", True, "No stored evidence items")

    issues = []
    compliance_count = 0
    covered = set()
    locked_until: list[datetime] = []

    for wi in worm_items:
        eid = str(wi.get("evidence_id") or "")
        label = eid or wi.get("object_key") or "unknown"
        missing = [
            field for field in ("bucket", "object_key", "version_id", "etag", "size")
            if wi.get(field) in (None, "")
        ]
        if missing:
            issues.append(f"{label}: missing {', '.join(missing)}")

        if eid and eid in evidence_map:
            covered.add(eid)
            worm_hash = wi.get("file_hash_sha256")
            manifest_hash = evidence_map[eid].get("file_hash_sha256")
            if worm_hash and manifest_hash and worm_hash != manifest_hash:
                issues.append(f"{eid}: hash mismatch worm vs manifest")
            item = evidence_map[eid]
            for worm_field, item_field in (("object_key", "storage_path"), ("version_id", "version_id"),
                                           ("size", "file_size_bytes")):
                if wi.get(worm_field) not in (None, "") and item.get(item_field) not in (None, "") \
                        and str(wi[worm_field]) != str(item[item_field]):
                    issues.append(f"{eid}: {worm_field} differs between worm_proof.json and the manifest")
            until, captured = _utc_moment(wi.get("retain_until")), _utc_moment(item.get("captured_at_utc"))
            if wi.get("retain_until") and until is None:
                issues.append(f"{eid}: retain_until is not a date")
            elif until and captured and until <= captured:
                issues.append(f"{eid}: the lock ended before the capture ({wi['retain_until']})")
            elif until:
                locked_until.append(until)

        mode = str(wi.get("retention_mode") or "").upper()
        if "COMPLIANCE" in mode:
            compliance_count += 1
        elif mode:
            issues.append(f"{label}: retention mode is {mode}, expected COMPLIANCE")
        else:
            issues.append(f"{label}: no retention mode recorded")

    uncovered = sorted(set(evidence_map) - covered)
    for eid in uncovered:
        issues.append(f"{eid}: no WORM proof for stored evidence item")

    if issues:
        return CheckResult(
            "WORM Proof", False,
            "\n".join(issues), exit_code=2
        )

    until = f"; locked until {_utc(min(locked_until))} at the earliest" if locked_until else ""
    return CheckResult(
        "WORM Proof", True,
        f"{len(worm_items)} item(s), {compliance_count} in COMPLIANCE mode, "
        f"all {len(evidence_map)} stored evidence item(s) covered{until}"
    )


def verify_event_package(zip_path: str, args, trusted_keys: set[str],
                         layout: tuple[str, frozenset[str]] = _AS_IS) -> VerificationReport:
    """All checks for one event Case Pack (1.0-1.3)."""
    report = VerificationReport()

    # 1. ZIP Integrity
    result = check_zip_integrity(zip_path)
    report.checks.append(result)
    if not result.passed:
        return report

    # 2. Extract and verify
    with tempfile.TemporaryDirectory(prefix="sentinel_verify_") as tmpdir:
        try:
            with zipfile.ZipFile(zip_path, 'r') as zf:
                safe_extract_archive(zf, tmpdir, layout=layout)
        except (zipfile.BadZipFile, ValueError) as exc:
            report.checks.append(
                CheckResult("ZIP Safe Extraction", False, str(exc), exit_code=1)
            )
            return report

        required = check_required_files(tmpdir)
        report.checks.append(required)
        if not required.passed:
            return report

        # Explicit package version, with legacy compatibility.
        report.checks.append(check_package_format(tmpdir))

        # Manifest hash verification
        report.checks.append(check_manifest_hashes(tmpdir))

        # Case Pack 1.2 media index / crawl map / network log / screenshots
        report.checks.append(check_capture_indexes(tmpdir))

        # Case Pack 1.3 WARC / HAR / MHTML / PDF / page metadata
        report.checks.append(check_capture_archives(tmpdir))
        # Signed on the user's device: the install's signature over its upload manifest
        device = check_device_signature(tmpdir)
        if device is not None:
            report.checks.append(device)

        # Case Pack 1.4 declared capture outcome
        report.checks.append(check_capture_outcome(tmpdir))
        # Case Pack 1.7 how every item was captured (warns when a 1.7 pack leaves it out)
        report.checks.append(check_capture_provenance(tmpdir))
        # The provenance block: present or not, its schema, and (schema 2) that it agrees
        report.checks.append(check_provenance_record(tmpdir))
        report.checks.append(check_evidence_against_audit(tmpdir))

        # Case Pack 1.6 derived files: listed, never counted as evidence, never a failure
        report.checks.append(check_derived_files(tmpdir))

        # Ed25519 Signature (strict by default)
        signature = check_signature(
            zip_path, tmpdir,
            allow_unsigned=args.allow_unsigned,
            trusted_keys=trusted_keys,
            allow_unpinned=args.allow_unpinned_key,
        )
        report.checks.append(signature)

        # Audit chain
        report.checks.append(check_audit_chain(tmpdir))

        # RFC3161 timestamps (strict by default)
        timestamps = check_rfc3161_tokens(
            tmpdir, args.trust_anchors, allow_no_timestamps=args.allow_no_timestamps
        )
        report.checks.append(timestamps)
        # A signer the reader marked retired or compromised (judged on the anchored stamps)
        key_status = check_key_status(signature, timestamps, getattr(args, "key_states", None) or {})
        if key_status:
            report.checks.append(key_status)

        # WORM proof (strict by default)
        report.checks.append(
            check_public_checkpoints(tmpdir, trusted_keys, trust_anchors=args.trust_anchors,
                                     key_states=getattr(args, "key_states", None) or {})
        )
        report.checks.append(check_bitcoin_proofs(tmpdir))
        report.checks.append(check_worm_proof(tmpdir, allow_no_worm=args.allow_no_worm))
        # Which authorities stamped what, in plain words: said only of a pack that verified
        time_evidence = check_time_evidence(timestamps)
        if time_evidence and report.all_passed:
            report.checks.append(time_evidence)

    return report



CASE_BUNDLE_FORMAT = "sentinel-case-bundle"
CASE_PACKAGE_FILES = {
    "manifest.json", "package_metadata.json", "timeline.json", "report.pdf", "timestamps.json",
}
CASE_MAX_UNCOMPRESSED_BYTES = 8 * 1024 * 1024 * 1024
_UUID_CHARS = set("0123456789abcdef-")


def _archive_manifest(zip_path: str, top: str = ""):
    """manifest.json of an archive without extracting it, or None."""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            info = zf.getinfo(f"{top}manifest.json")
            if info.file_size > 64 * 1024 * 1024:
                return None
            return json.loads(zf.read(info))
    except Exception:
        return None


def check_case_manifest(extract_dir: str):
    """Case package (sentinel-case-bundle/2.x): declared event packages, hashes, no extras."""
    name = "Case Manifest"
    try:
        manifest = _load_manifest(extract_dir)
        metadata = _load_json(os.path.join(extract_dir, "package_metadata.json"))
    except Exception as e:
        return CheckResult(name, False, f"Cannot read case manifest/metadata: {e}", exit_code=1), []
    version = str(manifest.get("package_format_version") or "")
    if manifest.get("package_format") != CASE_BUNDLE_FORMAT or not version.startswith("2."):
        return CheckResult(name, False, f"Unsupported case package format {version!r}",
                           exit_code=1), []
    case_id = (manifest.get("case") or {}).get("id") if isinstance(manifest.get("case"), dict) else None
    for key, expected in (("package_format", CASE_BUNDLE_FORMAT), ("package_scope", "case"),
                          ("package_format_version", version), ("case_id", case_id)):
        if metadata.get(key) != expected:
            return CheckResult(name, False, f"package_metadata.json {key} does not match the manifest",
                               exit_code=2), []
    events = manifest.get("events")
    if not isinstance(events, list) or not events:
        return CheckResult(name, False, "Case manifest declares no event packages", exit_code=1), []
    declared: set[str] = set()
    for item in events:
        if not isinstance(item, dict):
            return CheckResult(name, False, "Malformed event entry", exit_code=2), []
        event_id = str(item.get("event_id") or "").lower()
        if not event_id or not set(event_id) <= _UUID_CHARS:
            return CheckResult(name, False, f"Invalid event id {event_id!r}", exit_code=2), []
        expected_path = f"events/{event_id}.zip"
        if item.get("path") != expected_path or expected_path in declared:
            return CheckResult(name, False, f"Event {event_id}: unexpected or duplicate path",
                               exit_code=2), []
        declared.add(expected_path)
        path = os.path.join(extract_dir, "events", f"{event_id}.zip")
        if not os.path.isfile(path) or os.path.islink(path):
            return CheckResult(name, False, f"Event {event_id}: package file missing",
                               exit_code=2), []
        if _sha256_file(path) != str(item.get("sha256") or "").lower() or os.path.getsize(path) != item.get("size"):
            return CheckResult(name, False, f"Event {event_id}: package hash or size mismatch",
                               exit_code=2), []
    extras = []
    for root, _dirs, files in os.walk(extract_dir):
        for filename in files:
            rel = os.path.relpath(os.path.join(root, filename), extract_dir).replace(os.sep, "/")
            if rel in CASE_PACKAGE_FILES or rel in declared or rel.startswith("timestamp_tokens/"):
                continue
            extras.append(rel)
    if extras:
        return CheckResult(name, False, "Files not declared in the case manifest: "
                           + ", ".join(sorted(extras)[:10]), exit_code=2), []
    return CheckResult(
        name, True, f"case {case_id}: {len(events)} event package(s) declared and hash-verified"
    ), events


def _first_reason(detail: str) -> str:
    """The first line of a failure, with the reason itself when that line only counts them."""
    lines = [line.strip() for line in detail.splitlines() if line.strip()]
    if not lines:
        return "failed"
    if lines[0].endswith(":") and len(lines) > 1:
        return f"{lines[0]} {lines[1]}"
    return lines[0]


def _summarize_event(event_id: str, nested: VerificationReport) -> CheckResult:
    failed = [c for c in nested.checks if not c.passed]
    warned = [c for c in nested.checks if c.passed and c.warning]
    if failed:
        detail = "\n".join(f"{c.name}: {_first_reason(c.detail)}" for c in failed)
        detail += f"\nstatus {nested.status}"
        return CheckResult(f"Event {event_id}", False, detail, exit_code=nested.worst_exit_code,
                           status=nested.status)
    detail = f"{len(nested.checks)} checks passed"
    if warned:
        detail += " (warnings: " + ", ".join(c.name for c in warned) + ")"
    return CheckResult(f"Event {event_id}", True, detail, warning=bool(warned))


def verify_case_package(zip_path: str, args, trusted_keys: set[str],
                        layout: tuple[str, frozenset[str]] = _AS_IS) -> VerificationReport:
    """A case package: a signed, timestamped manifest over complete event Case Packs.

    The case manifest, its signature and payload timestamp are verified first;
    then every nested event package gets the full event verification. Each
    nested package must declare the event id and payload hash the case manifest
    records, and be signed by the same key as the case manifest.
    """
    report = VerificationReport()
    result = check_zip_integrity(zip_path)
    report.checks.append(result)
    if not result.passed:
        return report
    with tempfile.TemporaryDirectory(prefix="sentinel_verify_case_") as tmpdir:
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                safe_extract_archive(zf, tmpdir, layout=layout,
                                     max_uncompressed_bytes=CASE_MAX_UNCOMPRESSED_BYTES)
        except (zipfile.BadZipFile, ValueError) as exc:
            report.checks.append(CheckResult("ZIP Safe Extraction", False, str(exc), exit_code=1))
            return report
        manifest_check, events = check_case_manifest(tmpdir)
        report.checks.append(manifest_check)
        if not manifest_check.passed:
            return report
        case_signature = check_signature(zip_path, tmpdir, allow_unsigned=args.allow_unsigned,
                                         trusted_keys=trusted_keys,
                                         allow_unpinned=args.allow_unpinned_key)
        report.checks.append(case_signature)
        case_timestamps = check_rfc3161_tokens(tmpdir, args.trust_anchors,
                                               allow_no_timestamps=args.allow_no_timestamps)
        report.checks.append(case_timestamps)
        key_status = check_key_status(case_signature, case_timestamps,
                                      getattr(args, "key_states", None) or {})
        if key_status:
            report.checks.append(key_status)
        formal = _load_manifest(tmpdir).get("formal")
        if case_signature.passed and isinstance(formal, dict):
            report.checks.append(formal_approval_info(formal))
        case_stamps = [stamp for stamp in case_timestamps.facts.get("stamps") or []
                       if stamp["subject"] == "casepack_payload_hash"]
        time_lines = [_prefixed("Case manifest", line)
                      for line in time_evidence_lines(case_timestamps.facts)]
        case_signature = _load_manifest(tmpdir).get("signature") or {}
        case_signer = _normalize_key_hex(str(case_signature.get("public_key_hex") or ""))
        for item in events:
            event_id = str(item["event_id"]).lower()
            nested_path = os.path.join(tmpdir, "events", f"{event_id}.zip")
            nested_manifest = _archive_manifest(nested_path) or {}
            nested_signature = nested_manifest.get("signature") or {}
            problems = []
            if str(nested_manifest.get("event_id") or "").lower() != event_id:
                problems.append("event id differs from the case manifest")
            declared_hash = item.get("payload_hash_hex")
            if declared_hash and nested_signature.get("payload_hash_hex") != declared_hash:
                problems.append("signed payload hash differs from the case manifest")
            nested_signer = _normalize_key_hex(str(nested_signature.get("public_key_hex") or ""))
            other_key = bool(case_signer and nested_signer and nested_signer != case_signer)
            if other_key:
                problems.append("signed by a different key than the case manifest")
            if item.get("capture_outcome") != nested_manifest.get("capture_outcome"):
                problems.append("capture outcome differs from the case manifest")
            if (item.get("original_url"), item.get("capture_time_utc") or None) != (
                    nested_manifest.get("event_original_url"),
                    nested_manifest.get("event_created_at_utc") or None):
                problems.append("address or capture time differs from the case manifest")
            if problems:
                report.checks.append(CheckResult(
                    f"Event {event_id}", False, "; ".join(problems), exit_code=2,
                    status="WRONG_KEY" if other_key and len(problems) == 1 else "CONTENT_INCONSISTENT"))
                continue
            nested = verify_event_package(nested_path, args, trusted_keys)
            report.checks.append(_summarize_event(event_id, nested))
            time_lines.extend(_nested_time_lines(event_id, nested, case_stamps))
        if report.all_passed:
            report.checks.append(CheckResult(
                "Time Evidence", True,
                "\n".join([*time_lines, _anchor_line(case_timestamps.facts), TIME_MEANING]),
            ))
    return report


def formal_approval_info(formal: dict) -> CheckResult:
    """Information, not a check: who approved a Case Pack marked formal. The marking is part of
    the signed case manifest. A pack approved by the person who asked for it (the only member of
    the organization who could approve) says so; that is not two-person approval."""
    requested = str(formal.get("requested_by") or "unknown")
    approved = str(formal.get("approved_by") or "unknown")
    when = str(formal.get("approved_at_utc") or "unknown time")
    if formal.get("independent") is False or (requested == approved and requested != "unknown"):
        detail = (
            "Formal Case Pack, NOT independently approved: the person who asked for it "
            f"({requested}) approved it themselves at {when}, as the only member of the organization who could. "
            "For information; this does not change the result of the checks."
        )
    else:
        detail = (f"Formal Case Pack: requested by {requested}, approved by a second person "
                  f"({approved}) at {when}.")
    return CheckResult("Formal Approval (information)", True, detail)


def _prefixed(prefix: str, line: str) -> str:
    return f"{prefix}: {line[:1].lower()}{line[1:]}"


def _nested_time_lines(
    event_id: str, nested: VerificationReport, case_stamps: list[dict]
) -> list[str]:
    """Per capture inside a case pack: its own stamps, and the case stamps that also cover it."""
    timestamps = next((c for c in nested.checks if c.name == "RFC3161 Timestamps"), None)
    lines = [_prefixed(f"Event {event_id}", line)
             for line in time_evidence_lines(timestamps.facts if timestamps else {})]
    if not lines:
        lines = [f"Event {event_id}: no verified time stamp of its own"]
    if case_stamps:
        lines.append(
            f"Event {event_id}: the case manifest records this pack's SHA-256, so the case "
            "manifest's stamps (" + _authorities(case_stamps) + ") also cover it"
        )
    return lines


def verify_package(zip_path: str, args, trusted_keys: set[str]) -> VerificationReport:
    layout = repacked_layout(zip_path)
    manifest = _archive_manifest(zip_path, layout[0])
    case = isinstance(manifest, dict) and manifest.get("package_scope") == "case"
    report = (verify_case_package if case else verify_event_package)(
        zip_path, args, trusted_keys, layout)
    if any(layout) and all(c.passed for c in report.checks if c.name.startswith("ZIP ")):
        report.checks.append(packed_again_info(report, *layout))
    return report


def main():
    parser = argparse.ArgumentParser(
        description="PageWitness Offline Verifier — Case Pack integrity and provenance check",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("zip_path", nargs="?", help="Path to the Case Pack ZIP file")
    parser.add_argument(
        "--checkpoints",
        default=None,
        help="Downloaded public audit checkpoint log (/.well-known/sentinel-audit-checkpoints.json)"
        "; verified on its own and, with a Case Pack, compared with the pack's checkpoints",
    )
    parser.add_argument(
        "--receipt",
        default=None,
        help="A signed data receipt (the issuer's API answer for one receipt, saved as JSON): "
        "its signature and, once published, its inclusion in a signed public checkpoint",
    )
    parser.add_argument(
        "--public-key", "-k",
        action="append",
        default=[],
        help="Trusted Ed25519 public key (hex) of the issuing PageWitness instance; repeatable",
    )
    parser.add_argument(
        "--trusted-keys",
        default=None,
        help="File with trusted Ed25519 public keys, one hex key per line",
    )
    parser.add_argument(
        "--trust-anchors", "-t",
        help="PEM file with trusted TSA root/intermediate certificates",
        default=None
    )
    parser.add_argument(
        "--compromised-key",
        action="append",
        default=[],
        metavar="HEX@UTC",
        help="A pinned key reported compromised since a UTC moment (e.g. <hex>@2026-11-01T00:00:00Z); "
        "repeatable. A pack it signed passes only on an anchored time stamp older than that",
    )
    parser.add_argument(
        "--status-exit-codes",
        action="store_true",
        help="Exit with the named status's own code (docs/VERIFIER.md) instead of 0-6",
    )
    parser.add_argument(
        "--allow-unpinned-key",
        action="store_true",
        help="Accept a signature by the key inside the package, without a trusted key to compare",
    )
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Accept bundles without Ed25519 signature",
    )
    parser.add_argument(
        "--allow-no-worm",
        action="store_true",
        help="Accept bundles without worm_proof.json",
    )
    parser.add_argument(
        "--allow-no-timestamps",
        action="store_true",
        help="Accept bundles without RFC3161 timestamps bound to the signed content",
    )
    args = parser.parse_args()

    zip_path = args.zip_path
    if not zip_path and not args.checkpoints and not args.receipt:
        parser.error("give a Case Pack ZIP, --checkpoints, --receipt, or several")
    for path in (zip_path, args.checkpoints, args.receipt):
        if path and not os.path.exists(path):
            print(f"{C.FAIL}File not found: {path}{C.END}")
            sys.exit(1)

    try:
        trusted_keys = load_trusted_keys(args.public_key, args.trusted_keys)
        args.key_states = load_key_states(args.trusted_keys, args.compromised_key)
    except (OSError, ValueError) as exc:
        print(f"{C.FAIL}Invalid trusted key input: {exc}{C.END}")
        sys.exit(STATUS_CODES["ERROR"] if args.status_exit_codes else 1)
    # A key marked compromised is pinned: it still authenticates packs older than the compromise.
    trusted_keys |= set(args.key_states)

    report = verify_package(zip_path, args, trusted_keys) if zip_path else VerificationReport()
    log_digests = None
    if args.checkpoints:
        log_check, log_digests = verify_checkpoint_log(
            args.checkpoints, trusted_keys, args.trust_anchors, args.key_states
        )
        report.checks.append(log_check)
        if zip_path and log_check.passed:
            report.checks.append(check_pack_against_log(zip_path, log_digests))
        if not log_check.passed:
            log_digests = None
    if args.receipt:
        report.checks.append(verify_receipt_file(
            args.receipt, trusted_keys, args.key_states, args.trust_anchors,
            allow_unpinned=args.allow_unpinned_key, log_digests=log_digests,
        ))
    report.print_report()
    sys.exit(report.exit_code(args.status_exit_codes))

if __name__ == "__main__":
    main()

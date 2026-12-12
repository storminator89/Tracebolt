#!/usr/bin/env python3
"""Assemble an unsigned, read-only WinUI development test ZIP without executing Windows images."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
from xml.etree import ElementTree
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[2]
CORE = "Tracebolt.Setup.Core.dll"
HOST = "Tracebolt.Installer.Dev"
WARNING = "README-DEVELOPMENT.txt"
EVIDENCE = "TRACEBOLT-DEV-BUILD.json"
NATIVE_RUNTIME = {"Microsoft.UI.Xaml.dll", "coreclr.dll", "hostfxr.dll", "hostpolicy.dll"}
REQUIRED = {HOST + s for s in (".exe", ".dll", ".deps.json", ".runtimeconfig.json")} | NATIVE_RUNTIME
PUBLISH_ROLES = {name.casefold(): name for name in REQUIRED}
ARCHES = {"win-x64": (0x8664, "AMD64"), "win-arm64": (0xAA64, "ARM64")}
SHADOWS = {name.casefold() for name in (CORE, "Tracebolt.Setup.Core.h", WARNING, EVIDENCE, HOST + ".exe.manifest")}
HASH = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
UNSAFE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
DEVICE = re.compile(r"(?i)(?:con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])\Z")
MAX_FILE = 128 << 20
MAX_PACKAGE = 1 << 30
MAX_FILES = 8192
APP_XBF = frozenset({"App.xbf", "MainWindow.xbf"})
# Self-contained Windows App SDK 2.7 emits about 107 KiB of WinRT
# registrations before merging the app manifest. Bound the complete XML
# independently of the PE resource directory's larger structural limit.
MAX_MANIFEST_BYTES = 256 << 10


class Refused(ValueError):
    pass


def need(ok: object, message: str) -> None:
    if not ok:
        raise Refused(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        need(key not in result, "JSON evidence contains a duplicate key.")
        result[key] = value
    return result


def read_json(data: bytes, label: str) -> dict:
    try:
        doc = json.loads(data, object_pairs_hook=unique_object)
    except (UnicodeError, ValueError, RecursionError) as err:
        raise Refused(f"{label} is not unambiguous JSON.") from err
    need(isinstance(doc, dict), f"{label} must be a JSON object.")
    return doc


def no_link(st: os.stat_result) -> bool:
    return not stat.S_ISLNK(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & 0x400)


def check_dir(path: Path) -> Path:
    path = path.absolute()
    need(path.resolve(strict=True) == path, "Input/output parent paths must be canonical and not redirected.")
    for part in (path, *path.parents):
        st = part.lstat()
        need(no_link(st) and stat.S_ISDIR(st.st_mode), "A symbolic link, junction or non-directory path was refused.")
    return path


def regular(path: Path, max_bytes: int = MAX_FILE, *, allow_empty: bool = False) -> bytes:
    before = path.lstat()
    need(no_link(before) and stat.S_ISREG(before.st_mode) and int(not allow_empty) <= before.st_size <= max_bytes,
         "An input is empty, oversized, linked or not a regular file.")
    need(path.resolve(strict=True) == path, "An input path escaped its canonical directory.")
    with path.open("rb") as source:
        opened = os.fstat(source.fileno())
        need(same_file(before, opened), "An input changed while opening it.")
        data = source.read(max_bytes + 1)
        need(len(data) == opened.st_size and same_file(os.fstat(source.fileno()), opened),
             "An input changed while reading it.")
    need(same_file(path.lstat(), before), "An input changed after reading it.")
    return data


def same_file(a: os.stat_result, b: os.stat_result) -> bool:
    # Windows may synthesize different permission bits for a path and an open
    # descriptor; compare file type, identity when available, size, and time.
    return (no_link(a) and no_link(b) and stat.S_IFMT(a.st_mode) == stat.S_IFMT(b.st_mode) and
            (not a.st_ino or not b.st_ino or (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)) and
            (a.st_size, a.st_mtime_ns) == (b.st_size, b.st_mtime_ns))


def windows_component(name: str) -> bool:
    return bool(name) and not UNSAFE.search(name) and name[-1] not in ". " and not DEVICE.fullmatch(name.split(".")[0].rstrip())


def publish_files(directory: Path) -> tuple[list[tuple[str, Path]], list[str]]:
    files, empty = [], []
    seen = set()
    pending = [directory]
    total = 0
    while pending:
        folder = pending.pop()
        children = list(folder.iterdir())
        if not children and folder != directory:
            empty.append(folder.relative_to(directory).as_posix())
        for path in children:
            rel = path.relative_to(directory).as_posix()
            canonical_name = rel.casefold()
            st = path.lstat()
            need(windows_component(path.name) and canonical_name not in seen and path.name.casefold() not in SHADOWS,
                 "Unsafe, ambiguous, or shadowing Windows publish name refused.")
            need(len(seen) < MAX_FILES and len(rel) <= 512 and no_link(st), "Oversized or linked publish tree refused.")
            seen.add(canonical_name)
            if stat.S_ISDIR(st.st_mode):
                pending.append(path)
            else:
                need(stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE,
                     "A published dependency is oversized or not a regular file.")
                total += st.st_size
                need(total <= MAX_PACKAGE, "The publish tree exceeds the development package size limit.")
                files.append((rel, path))
    files.sort()
    missing = PUBLISH_ROLES.keys() - {name.casefold() for name, _ in files}
    need(not missing, "Publish output is missing required WinUI or self-contained runtime files: " +
         ", ".join(sorted(PUBLISH_ROLES[key] for key in missing)))
    return files, sorted(empty)


class PE:
    """Small, bounds-checked PE evidence reader. Never loads a DLL or executable."""

    def __init__(self, data: bytes, label: str):
        self.data, self.label = data, label
        self.check(256 <= len(data) <= MAX_FILE and data[:2] == b"MZ", "is not an MZ image")
        pe, = struct.unpack_from("<I", data, 0x3C)
        self.check(0x40 <= pe <= len(data) - 24 and data[pe:pe + 4] == b"PE\0\0", "has no valid PE header")
        self.machine, count, _, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
        self.dll = bool(chars & 0x2000)
        opt = pe + 24
        first = opt + opt_size
        self.check(1 <= count <= 96 and opt_size >= 96 and first + count * 40 <= len(data), "has invalid section/header bounds")
        magic, = struct.unpack_from("<H", data, opt)
        self.check(magic in (0x20B, 0x10B), "has an unsupported optional header")
        self.pe64 = magic == 0x20B
        table = 112 if self.pe64 else 96
        self.check(opt_size >= table, "has a truncated optional header")
        self.subsystem, = struct.unpack_from("<H", data, opt + 68)
        directory_count, = struct.unpack_from("<I", data, opt + table - 4)
        self.check(directory_count <= (opt_size - table) // 8, "has a truncated data directory")
        self.directories = [struct.unpack_from("<II", data, opt + table + i * 8) for i in range(directory_count)]
        self.sections = []
        for i in range(count):
            _, _, rva, size, offset = struct.unpack_from("<8sIIII", data, first + 40 * i)
            self.check(offset + size <= len(data), "has a section outside the image")
            if size:
                self.sections.append((rva, size, offset))

    def check(self, valid: object, problem: str) -> None:
        need(valid, f"{self.label} {problem}.")

    def directory(self, index: int) -> tuple[int, int]:
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def map(self, rva: int, size: int) -> int:
        allowed = [offset + rva - start for start, length, offset in self.sections if start <= rva and size > 0 and rva - start + size <= length]
        self.check(len(allowed) == 1, "has a missing or ambiguous PE resource address")
        return allowed[0]

    def native(self, machine: int, *, dll: bool) -> None:
        self.check(self.pe64 and self.machine == machine and self.dll == dll, "does not match the required architecture or image kind")

    def manifests(self) -> list[bytes]:
        rva, size = self.directory(2)
        self.check(16 <= size <= 2 << 20, "does not have a bounded embedded Windows manifest")
        base = self.map(rva, size)

        def entries(relative: int) -> dict[int, int]:
            self.check(relative <= size - 16, "contains an out-of-bounds resource directory")
            named, numbered = struct.unpack_from("<HH", self.data, base + relative + 12)
            self.check(named + numbered <= 1024 and relative + 16 + 8 * (named + numbered) <= size,
                       "contains invalid resource entries")
            entries = {}
            for i in range(named, named + numbered):
                identity, target = struct.unpack_from("<II", self.data, base + relative + 16 + 8 * i)
                self.check(identity < 65536 and identity not in entries, "contains an ambiguous resource identifier")
                entries[identity] = target
            return entries

        def subdir(item: int) -> dict[int, int]:
            self.check(bool(item & 0x80000000), "contains an invalid resource hierarchy")
            return entries(item & 0x7fffffff)

        roots = entries(0)
        self.check(24 in roots, "lacks RT_MANIFEST")
        ids = subdir(roots[24])
        self.check(set(ids) == {1}, "lacks one unambiguous executable manifest")
        langs = subdir(ids[1])
        self.check(0 < len(langs) <= 16, "has no usable manifest language leaf")
        results = []
        for leaf in langs.values():
            self.check(leaf <= size - 16, "contains an invalid manifest leaf")
            addr, length, _, _ = struct.unpack_from("<IIII", self.data, base + leaf)
            self.check(length > 0, "contains an empty manifest leaf")
            self.check(length <= MAX_MANIFEST_BYTES,
                       f"contains a manifest leaf of {length} bytes (limit {MAX_MANIFEST_BYTES})")
            start = self.map(addr, length)
            self.check(base <= start and start + length <= base + size, "has manifest data outside its resource directory")
            results.append(self.data[start:start + length])
        return results

    def as_invoker(self) -> None:
        self.check(self.subsystem == 2 and self.directory(4) == (0, 0), "is not an unsigned Windows GUI development executable")
        for manifest in self.manifests():
            try:
                xml = manifest.rstrip(b"\0").decode("utf-8-sig")
                self.check("<!" not in xml, "contains unsupported declarations in its manifest")
                tree = ElementTree.fromstring(xml)
            except (UnicodeError, ElementTree.ParseError) as err:
                raise Refused(f"{self.label} has malformed execution-level XML.") from err
            ns = "{urn:schemas-microsoft-com:asm.v3}"
            levels = tree.findall(f"{ns}trustInfo/{ns}security/{ns}requestedPrivileges/{ns}requestedExecutionLevel")
            all_levels = [el for el in tree.iter() if el.tag.split("}")[-1] == "requestedExecutionLevel"]
            self.check(len(levels) == len(all_levels) == 1 and levels[0].attrib == {"level": "asInvoker", "uiAccess": "false"},
                       "does not declare asInvoker without uiAccess")

    def verify_bridge_export(self) -> None:
        rva, length = self.directory(0)
        self.check(40 <= length <= 1 << 20, "has no bounded export directory")
        pos = self.map(rva, length)
        _, _, _, _, _, _, function_count, name_count, functions, names, ordinals = struct.unpack_from("<IIHHIIIIIII", self.data, pos)
        self.check(0 < name_count <= function_count <= 1024, "has an invalid ABI export table")
        names_offset = self.map(names, 4 * name_count)
        ordinals_offset = self.map(ordinals, 2 * name_count)
        function_offset = self.map(functions, 4 * function_count)
        tb_exports = []
        for index in range(name_count):
            name_rva, = struct.unpack_from("<I", self.data, names_offset + 4 * index)
            name_offset = self.map(name_rva, 1)
            tail = self.data.find(b"\0", name_offset, name_offset + 256)
            self.check(tail >= name_offset, "has an invalid ABI export name")
            self.map(name_rva, tail - name_offset + 1)
            name = self.data[name_offset:tail]
            if name.startswith(b"TB"):
                tb_exports.append(name)
                ordinal, = struct.unpack_from("<H", self.data, ordinals_offset + 2 * index)
                self.check(ordinal < function_count, "has an invalid ABI export ordinal")
                address, = struct.unpack_from("<I", self.data, function_offset + 4 * ordinal)
                self.check(address != 0 and not rva <= address < rva + length, "does not contain a direct bridge ABI export")
                self.map(address, 1)
        self.check(tb_exports == [b"TBSetupExchange"], "does not contain exactly the expected TBSetupExchange ABI")

    def managed_resources(self, machine: int) -> dict | None:
        rva, size = self.directory(14)
        # WinExe compiles a managed entry-point assembly even when the apphost
        # gives the assembly a .dll filename. Only native DLLs require the
        # COFF IMAGE_FILE_DLL flag; identify this file by its CLI header.
        self.check(rva != 0 and 72 <= size <= 4096, "does not contain a CLR assembly header")
        cli = self.map(rva, size)
        header_size, = struct.unpack_from("<I", self.data, cli)
        self.check(72 <= header_size <= size, "has an invalid CLR assembly header size")
        # A platform-specific WinExe must match the apphost. AnyCPU is stored
        # as PE32/I386 with IL-only code and no 32-bit runtime requirement.
        flags, = struct.unpack_from("<I", self.data, cli + 16)
        il_only, requires_32bit = 0x1, 0x2
        any_cpu = not self.pe64 and self.machine == 0x14C and bool(flags & il_only)
        self.check(not (flags & requires_32bit) and (any_cpu or (self.pe64 and self.machine == machine)),
                   "does not match the host architecture")
        meta_rva, meta_size = struct.unpack_from("<II", self.data, cli + 8)
        self.check(meta_size >= 16, "has no bounded CLR metadata")
        offset = self.map(meta_rva, meta_size)
        self.check(self.data[offset:offset + 4] == b"BSJB", "has no bounded CLR metadata")
        resources_rva, resources_size = struct.unpack_from("<II", self.data, cli + 24)
        if resources_rva == resources_size == 0:
            return None
        start = self.map(resources_rva, resources_size)
        return {"bytes": resources_size, "sha256": sha(self.data[start:start + resources_size])}


def verify_core(core: Path, rev: str, rid: str, builder_sha256: str) -> tuple[bytes, dict]:
    build = regular(core / "BUILD.json", 65536)
    meta = read_json(build, "Core BUILD.json")
    need(meta.get("schema") == "tracebolt.winui-development-core-build.v1" and
         meta.get("status") == "unsigned-development-bridge-not-an-installer" and
         meta.get("sourceKind") == "clean-git-commit" and meta.get("nativeExecution") is False,
         "Core BUILD.json is not exact-head unsigned development evidence.")
    need(meta.get("sourceCommit") == rev and meta.get("builderSha256") == builder_sha256,
         "The core was not built from this exact checkout and reviewed builder.")
    targets = meta.get("targets")
    need(isinstance(targets, dict) and set(targets) <= ARCHES.keys() and rid in targets,
         "The core build has no matching architecture.")
    target = targets[rid]
    machine, reported = ARCHES[rid]
    need(isinstance(target, dict) and target.get("machine") == reported and target.get("export") == "TBSetupExchange",
         "The core target evidence does not match the requested architecture and ABI.")
    for digest in (target.get("dllSha256"), target.get("serviceSha256"), meta.get("sourceInputsSHA256")):
        need(isinstance(digest, str) and HASH.fullmatch(digest), "Core evidence contains an invalid digest.")
    dll = regular(check_dir(core / rid) / CORE)
    need(sha(dll) == target["dllSha256"], "Core DLL does not match its recorded build digest.")
    pe = PE(dll, "Native bridge")
    pe.native(machine, dll=True)
    need(pe.directory(4) == (0, 0), "Only an unsigned development bridge is accepted.")
    pe.verify_bridge_export()
    return dll, {"buildManifestSha256": sha(build), "dllSha256": target["dllSha256"],
                 "serviceSha256": target["serviceSha256"], "sourceInputsSHA256": meta["sourceInputsSHA256"],
                 "abi": "TBSetupExchange"}


def zip_entry(archive: ZipFile, name: str, data: bytes, *, directory: bool = False) -> None:
    item = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    item.create_system = 3
    item.external_attr = ((0o40755 if directory else 0o100644) << 16) | (0x10 if directory else 0)
    archive.writestr(item, data, compress_type=ZIP_DEFLATED, compresslevel=6)


def assemble(publish: Path, core: Path, output: Path, rev: str, rid: str, builder_sha256: str) -> None:
    need(COMMIT.fullmatch(rev) and rid in ARCHES, "Use an exact full source commit and a supported Windows RID.")
    publish, core = check_dir(publish), check_dir(core)
    output = output.absolute()
    check_dir(output.parent)
    need(output.resolve() == output and not os.path.lexists(output) and not output.is_relative_to(ROOT),
         "Output must be a new canonical directory outside the checkout.")
    need(all(not left.is_relative_to(right) and not right.is_relative_to(left)
             for left, right in ((publish, core), (publish, output), (core, output))),
         "Input and output folders must be distinct and not nested.")
    files, empty = publish_files(publish)
    bridge, evidence = verify_core(core, rev, rid, builder_sha256)
    machine, reported = ARCHES[rid]
    out_name = f"tracebolt-winui-dev-{rid}.zip"
    notice = ("TRACEBOLT WINUI DEVELOPMENT TEST BUILD\n\n"
              "This unsigned build is for inspecting the Windows setup and reviewing public configuration.\n"
              "Run as a normal user. Do not elevate it, lower Windows protections, or use it as a release.\n"
              "Install and remove are blocked. The package does not pair or start a Windows service.\n"
              "Extract the entire folder before opening Tracebolt.Installer.Dev.exe.\n"
              "Native launch and XAML loading were not verified during assembly.\n").encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="tracebolt-winui-assembly-", dir=output.parent) as work:
        deliver = Path(work) / "deliver"
        deliver.mkdir()
        target = deliver / out_name
        contents, resources, app_xbf = {}, [], []
        managed = None
        total = len(bridge) + len(notice)
        with ZipFile(target, "w", allowZip64=True) as archive:
            for directory in empty:
                zip_entry(archive, directory + "/", b"", directory=True)
            for name, path in files:
                role = PUBLISH_ROLES.get(name.casefold(), "")
                maximum = 8 << 20 if role.endswith(".json") else MAX_FILE
                data = regular(path, maximum, allow_empty=not role)
                total += len(data)
                need(total <= MAX_PACKAGE, "Assembled folder exceeds its size limit.")
                if role == HOST + ".exe":
                    host = PE(data, "WinUI host")
                    host.native(machine, dll=False)
                    host.as_invoker()
                elif role == HOST + ".dll":
                    managed = PE(data, "WinUI managed assembly").managed_resources(machine)
                elif role in NATIVE_RUNTIME:
                    PE(data, role).native(machine, dll=True)
                elif role == HOST + ".deps.json":
                    runtime = read_json(data, "Managed dependency manifest").get("runtimeTarget")
                    need(isinstance(runtime, dict) and isinstance(runtime.get("name"), str) and runtime["name"].endswith("/" + rid),
                         "Managed dependency manifest selects the wrong runtime architecture.")
                elif role == HOST + ".runtimeconfig.json":
                    options = read_json(data, "Managed runtime configuration").get("runtimeOptions")
                    need(isinstance(options, dict) and isinstance(options.get("includedFrameworks"), list) and
                         bool(options["includedFrameworks"]) and not any(k in options for k in ("framework", "frameworks")),
                         "Managed runtime configuration is not self-contained.")
                digest = sha(data)
                contents[name] = {"bytes": len(data), "sha256": digest}
                if data and Path(name).suffix.lower() in (".pri", ".xbf"):
                    resources.append(name)
                if data and name in APP_XBF:
                    app_xbf.append(name)
                zip_entry(archive, name, data)
            previous = publish_files(publish)
            need(previous == (files, empty), "Publish tree changed during assembly.")
            need(set(app_xbf) == APP_XBF, "App XAML resources missing: publish App.xbf and MainWindow.xbf at the package root.")
            for name, data in ((CORE, bridge), (WARNING, notice)):
                contents[name] = {"bytes": len(data), "sha256": sha(data)}
                zip_entry(archive, name, data)
            zip_entry(archive, EVIDENCE, json_bytes({
                "schema": "tracebolt.winui-development-test-package.v1", "sourceCommit": rev,
                "rid": rid, "machine": reported, "status": "unsigned-read-only-development-test",
                "requestedExecutionLevel": "asInvoker", "nativeExecution": False, "xamlLoadVerified": False,
                "core": evidence, "files": contents, "resourceEvidence": {
                    "publishedPriOrXbf": resources, "appXbf": app_xbf, "managedResourceDirectory": managed,
                },
            }))
        with target.open("rb") as source:
            checksum = hashlib.file_digest(source, "sha256").hexdigest()
        (deliver / "SHA256SUMS").write_bytes(f"{checksum}  {out_name}\n".encode("ascii"))
        need(not os.path.lexists(output), "Output appeared during assembly.")
        deliver.rename(output)


def checked_revision(rev: str) -> str:
    need(COMMIT.fullmatch(rev), "A lowercase full source commit is required.")
    commands = [("rev-parse", "--show-toplevel"), ("rev-parse", "HEAD"), ("status", "--porcelain", "--untracked-files=all")]
    top, head, status = [subprocess.check_output(["git", *cmd], cwd=ROOT, text=True, encoding="utf-8").strip() for cmd in commands]
    need(Path(top).resolve() == ROOT and head == rev and not status, "Run from a clean checkout of the exact requested commit.")
    # Core build runs on Unix, assembly on Windows. Use tracked bytes rather
    # than hashing a Windows checkout potentially transformed to CRLF.
    builder = subprocess.check_output(["git", "show", f"{rev}:deploy/windows-winui/build-dev-core.py"], cwd=ROOT)
    need(0 < len(builder) <= 65536, "Reviewed development-core builder bounds were exceeded.")
    return sha(builder)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--rid", choices=ARCHES, required=True)
    parser.add_argument("--publish", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        builder_hash = checked_revision(args.source_commit)
        assemble(args.publish, args.core, args.output, args.source_commit, args.rid, builder_hash)
    except (OSError, Refused, RuntimeError, subprocess.SubprocessError) as err:
        parser.exit(1, f"WinUI development package refused: {err}\n")


if __name__ == "__main__":
    main()

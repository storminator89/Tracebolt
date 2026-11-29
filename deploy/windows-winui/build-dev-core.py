#!/usr/bin/env python3
"""Compile the unsigned WinUI development bridge without running a target image."""

from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LEGACY_BUILD = HERE.parent / "windows-setup" / "build-setup.py"
spec = importlib.util.spec_from_file_location("windows_setup_build", LEGACY_BUILD)
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)

TOOLCHAIN = "23.1.6"
TAGS = "tracebolt_setup,tracebolt_winui"
DLL = "Tracebolt.Setup.Core.dll"
SERVICE_VERSION = "v0.0.0-winui-dev"
SYSTEM_IMPORTS = frozenset({
    "kernel32.dll",
    "api-ms-win-crt-private-l1-1-0.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll",
})
ARCHES = {
    "amd64": ("win-x64", "x86_64", "AMD64", "0x8664"),
    "arm64": ("win-arm64", "aarch64", "ARM64", "0xAA64"),
}


def tool(directory: Path, base: str) -> Path:
    path = directory / (base + (".exe" if os.name == "nt" else ""))
    legacy.require(path.is_file(), f"Required LLVM-MinGW tool missing: {base}.")
    return path


def checked_compiler(directory: Path, triple_arch: str) -> Path:
    compiler = tool(directory, triple_arch + "-w64-mingw32-clang")
    version = subprocess.check_output([str(compiler), "--version"], text=True)
    expected = rf"(?m)^clang version {re.escape(TOOLCHAIN)}(?:\s|$)"
    legacy.require(re.search(expected, version), "Use the reviewed LLVM-MinGW compiler version.")
    triple = subprocess.check_output([str(compiler), "-dumpmachine"], text=True).strip()
    legacy.require(triple.startswith(triple_arch + "-") and ("mingw" in triple or "windows" in triple),
                   "The compiler does not target the requested Windows architecture.")
    return compiler


def inspect_bridge(reader: Path, dll: Path, machine: str, numeric: str) -> dict:
    scan = subprocess.check_output([str(reader), "--file-headers", "--coff-exports",
                                    "--coff-imports", str(dll)], text=True)
    legacy.require(re.search(rf"(?mi)^\s*Machine: IMAGE_FILE_MACHINE_{machine} \({numeric}\)$", scan),
                   "Incorrect native bridge machine.")
    legacy.require(re.search(r"(?m)^\s*IMAGE_FILE_DLL(?:\s|$)", scan), "The native bridge is not a DLL.")
    seen = re.findall(r"(?m)^\s*Name: (TB[A-Za-z0-9_]+)\s*$", scan)
    legacy.require(seen == ["TBSetupExchange"], "The native bridge ABI export is absent or changed.")
    imports = sorted(set(re.findall(r"(?mi)^\s*Name: ([A-Za-z0-9_.-]+\.dll)\s*$", scan)))
    legacy.require(bool(imports) and {name.lower() for name in imports} <= SYSTEM_IMPORTS,
                   "Unexpected native DLL import; do not bundle a loose compiler runtime.")
    return {"machine": machine, "export": seen[0], "imports": imports}


def compiler_value(path: Path) -> str:
    # Go parses CC as a quoted argument list. Preserve a native compiler path
    # with spaces while rejecting quote/newline ambiguity.
    raw = str(path)
    legacy.require(not any(c in raw for c in '\"\n\r'), "Ambiguous compiler path.")
    return f'"{raw}"' if any(c.isspace() for c in raw) else raw


def check_source(root: Path, revision: str, snapshot: bool) -> str:
    kind = legacy.git_source(root, revision, snapshot)
    # A snapshot may include uncommitted work but names only its actual base.
    head = legacy.run(["git", "rev-parse", "HEAD"], root, capture_output=True,
                      text=True).stdout.strip()
    legacy.require(head == revision, "Source base does not match the current checkout.")
    return kind


def build(root: Path, out: Path, rev: str, snapshot: bool, arches: list[str],
          go: str, llvm_bin: Path) -> None:
    out = out.absolute()
    legacy.require(out == out.resolve() and not out.is_relative_to(root) and
                   not out.exists() and out.parent.is_dir(),
                   "Output must be a new, canonical folder outside the checkout.")
    source_kind = check_source(root, rev, snapshot)
    tracked = None if snapshot else legacy.exact_input_blobs(root, rev)
    inputs, contents = legacy.source_inputs(root, tracked)
    input_hash = legacy.sha256(legacy.canonical_json(inputs))
    expected_go = next(line.split()[1] for line in contents["go.mod"].decode().splitlines()
                       if line.startswith("go "))
    env = legacy.isolated_environment(arches[0])
    actual_go = legacy.run([go, "env", "GOVERSION"], root, env=env,
                           capture_output=True, text=True).stdout.strip()
    legacy.require(actual_go == "go" + expected_go, "Use the exact Go version in go.mod.")
    host = legacy.run([go, "env", "GOHOSTOS", "GOHOSTARCH"], root, env=env,
                       capture_output=True, text=True).stdout.splitlines()
    legacy.require(len(host) == 2 and host[0] in ("linux", "windows", "darwin") and
                   host[1] in ARCHES, "Unsupported build host.")
    host_env = dict(env, GOOS=host[0], GOARCH=host[1])
    legacy.run([go, "mod", "verify"], root, env=env)
    reader = tool(llvm_bin, "llvm-readobj")
    with tempfile.TemporaryDirectory(prefix="tracebolt-winui-dev-", dir=out.parent) as work:
        scratch = Path(work)
        src, deliver = scratch / "source", scratch / "unsigned-dev"
        for rel, data in contents.items():
            path = src / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        # Never import a personalized bootstrap, or leave generated binaries in
        # the source checkout. The reviewed 'none' placeholder stays embedded.
        command = src / "cmd/windows-service"
        embedded = command / "setup_payload"
        evidence = {}
        for arch in arches:
            rid, triple, machine, numeric = ARCHES[arch]
            dest = deliver / rid
            dest.mkdir(parents=True)
            arch_env = legacy.isolated_environment(arch)
            resource = command / f"resource_windows_{arch}.syso"
            resource.write_bytes(legacy.resources.coff_resources(SERVICE_VERSION, rev, arch, setup=False))
            built_service = scratch / f"service-{arch}.exe"
            args = [go, "build", "-trimpath", "-buildvcs=false", "-mod=readonly"]
            legacy.run([*args, "-ldflags=-buildid= -s -w", "-o", str(built_service),
                        "./cmd/windows-service"], src, env=arch_env)
            service_data = built_service.read_bytes()
            legacy.resources.verify_pe(service_data, SERVICE_VERSION, rev, arch, setup=False)
            manifest = legacy.canonical_json(legacy.package_manifest(SERVICE_VERSION, rev, arch, service_data))
            (embedded / "manifest.json").write_bytes(manifest)
            (embedded / "service.exe").write_bytes(service_data)
            # Executes only the existing host-native static verifier, never the
            # newly compiled Windows service or DLL.
            legacy.run([go, "run", "-trimpath", "-buildvcs=false", "-mod=readonly",
                        "./deploy/windows-setup/verify-package.go", str(embedded / "manifest.json"),
                        str(built_service)], src, env=host_env)
            resource.unlink()

            compiler = checked_compiler(llvm_bin, triple)
            c_env = dict(arch_env, CGO_ENABLED="1", CC=compiler_value(compiler),
                         CGO_CFLAGS="", CGO_CPPFLAGS="", CGO_CXXFLAGS="", CGO_LDFLAGS="")
            dll = dest / DLL
            legacy.run([*args, "-buildmode=c-shared", f"-tags={TAGS}", "-o", str(dll),
                        "./cmd/windows-service"], src, env=c_env)
            data = dll.read_bytes()
            legacy.require(0 < len(data) <= legacy.MAX_IMAGE and service_data in data and manifest in data,
                           "The bridge does not embed the exact reviewed service bytes and manifest.")
            checks = inspect_bridge(reader, dll, machine, numeric)
            header = dll.with_suffix(".h")
            legacy.require(header.is_file() and "TBSetupExchange" in header.read_text(encoding="utf-8"),
                           "Missing generated C ABI header.")
            evidence[rid] = {**checks, "dllSha256": legacy.sha256(data),
                             "headerSha256": legacy.sha256(header.read_bytes()),
                             "serviceSha256": legacy.sha256(service_data)}
        after, _ = legacy.source_inputs(root, tracked)
        legacy.require(inputs == after, "Build source changed during compilation.")
        check_source(root, rev, snapshot)
        (deliver / "BUILD.json").write_bytes(legacy.canonical_json({
            "schema": "tracebolt.winui-development-core-build.v1",
            "status": "unsigned-development-bridge-not-an-installer",
            "sourceCommit": rev, "sourceKind": source_kind, "sourceInputsSHA256": input_hash,
            "goVersion": actual_go, "llvmMinGWVersion": TOOLCHAIN, "targets": evidence,
            "builderSha256": legacy.sha256(Path(__file__).read_bytes()),
            "nativeExecution": False,
        }))
        legacy.require(not out.exists(), "Output appeared during compilation.")
        deliver.rename(out)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--llvm-bin", type=Path, required=True, help="Verified LLVM-MinGW bin directory.")
    p.add_argument("--output", type=Path, required=True, help="New output directory outside the checkout.")
    p.add_argument("--source-commit", required=True, help="The full reviewed source commit, or base for a snapshot.")
    p.add_argument("--source-snapshot", action="store_true", help="Label an uncommitted development source snapshot.")
    p.add_argument("--arch", choices=ARCHES, action="append", help="Target, may repeat; default both.")
    p.add_argument("--go", default="go", help="Executable path of the exact Go version from go.mod.")
    args = p.parse_args()
    arches = args.arch or list(ARCHES)
    try:
        legacy.require(len(arches) == len(set(arches)), "Duplicate architectures.")
        go = shutil.which(args.go)
        legacy.require(go is not None, "Go executable missing.")
        build(HERE.parents[1], args.output, args.source_commit, args.source_snapshot,
              arches, go, args.llvm_bin.resolve(strict=True))
    except (legacy.Rejected, subprocess.SubprocessError, OSError) as err:
        p.exit(1, f"Development bridge build refused: {err}\n")


if __name__ == "__main__":
    main()

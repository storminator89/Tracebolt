"""Packaging/resource fixtures only. Never execute Setup or native service code."""
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("setup_builder", ROOT / "deploy/windows-setup/build-setup.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
r = builder.resources
VERSION = "v0.1.0-setup.1"
SOURCE = "a" * 40


def fixture_pe(coff, setup=True, suffix=b""):
    """Minimal PE mapping a COFF resource section, separate from production parser."""
    machine, _, _, _, _, _, _ = struct.unpack_from("<HHIIIHH", coff)
    section = struct.unpack_from("<8sIIIIIIHHI", coff, 20)
    _, _, _, size, pointer, relocation_pointer, _, relocations, _, _ = section
    data = bytearray(coff[pointer:pointer + size])
    for i in range(relocations):
        offset, symbol, kind = struct.unpack_from("<IIH", coff, relocation_pointer + 10 * i)
        assert symbol == 0 and kind in (2, 3)
        struct.pack_into("<I", data, offset, struct.unpack_from("<I", data, offset)[0] + 0x1000)
    header = bytearray(512)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x84, machine, 1, 0, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into("<H", header, optional, 0x20B)
    struct.pack_into("<H", header, optional + 68, 2 if setup else 3)
    struct.pack_into("<I", header, optional + 108, 16)
    struct.pack_into("<II", header, optional + 112 + 16, 0x1000, len(data))
    struct.pack_into("<8sIIIIIIHHI", header, optional + 240, b".rsrc\0\0\0", len(data), 0x1000, len(data), 512, 0, 0, 0, 0, 0x40000040)
    return bytes(header) + data + suffix


class ResourceTests(unittest.TestCase):
    def test_semver_rejects_ambiguous_or_unbounded_values(self):
        for version in ["0.1.0", "v01.0.0", "v1.0.0-01", "v1.0.0/a", "v1.0.0\n", "v65536.0.0", "v1.2.3+" + "x" * 80]:
            with self.subTest(version=version), self.assertRaises(r.Rejected):
                r.version_parts(version)
        self.assertEqual(r.version_parts("v1.2.3-rc.1+abc"), (1, 2, 3, 0))

    def test_version_and_uac_are_deterministic_for_both_architectures(self):
        for arch in r.MACHINES:
            for setup in [False, True]:
                with self.subTest(arch=arch, setup=setup):
                    obj = r.coff_resources(VERSION, SOURCE, arch, setup=setup)
                    self.assertEqual(obj, r.coff_resources(VERSION, SOURCE, arch, setup=setup))
                    image = fixture_pe(obj, setup)
                    metadata = r.verify_pe(image, VERSION, SOURCE, arch, setup=setup)
                    self.assertEqual(metadata["uac"], "requireAdministrator" if setup else "asInvoker")
                    self.assertEqual(metadata["authenticode"], "unsigned")
                    self.assertIn(SOURCE.encode("utf-16le"), image)

    def test_file_prerelease_flag_ignores_build_metadata(self):
        # Decode the actual fixed file info, not a value reported by verify_pe:
        # the verifier and the writer intentionally share the resource generator.
        for version, expected in [("v1.2.3", 0), ("v1.2.3+build-42", 0),
                                  ("v1.2.3-rc.1", 2), ("v1.2.3-rc.1+build-42", 2)]:
            for setup in (False, True):
                with self.subTest(version=version, setup=setup):
                    image = fixture_pe(r.coff_resources(version, SOURCE, "amd64", setup=setup), setup)
                    info = r.inspect_pe(image)["resources"][(16, 1, 0x0409)]
                    # VS_VERSION_INFO: three WORDs, UTF-16 key + NUL, DWORD alignment.
                    start = (6 + len("VS_VERSION_INFO\0".encode("utf-16le")) + 3) & ~3
                    fixed = struct.unpack_from("<13I", info, start)
                    self.assertEqual(fixed[0], 0xFEEF04BD)
                    mask, flags = fixed[6:8]
                    self.assertEqual(mask & 2, 2)
                    self.assertEqual(flags & 2, expected)

    def test_resource_tree_and_coff_relocations(self):
        obj = r.coff_resources(VERSION, SOURCE, "arm64", setup=True)
        header = struct.unpack_from("<HHIIIHH", obj)
        self.assertEqual(header[:3], (0xAA64, 1, 0))
        section = struct.unpack_from("<8sIIIIIIHHI", obj, 20)
        self.assertEqual(section[7], 2)
        self.assertEqual([struct.unpack_from("<IIH", obj, section[5] + 10 * i)[2] for i in range(2)], [2, 2])

    def test_tamper_wrong_machine_and_signed_candidate_fail(self):
        image = fixture_pe(r.coff_resources(VERSION, SOURCE, "amd64", setup=True))
        mutations = [image.replace(b"requireAdministrator", b"requireAdministrat0r"), image[:100]]
        signed = bytearray(image)
        struct.pack_into("<II", signed, 0x98 + 112 + 32, len(image), 8)
        mutations.append(bytes(signed))
        for item in mutations:
            with self.subTest(length=len(item)), self.assertRaises(r.Rejected):
                r.verify_pe(item, VERSION, SOURCE, "amd64", setup=True)
        with self.assertRaises(r.Rejected):
            r.verify_pe(image, VERSION, SOURCE, "arm64", setup=True)

    def test_dangerous_resource_offsets_fail_closed(self):
        original = fixture_pe(r.coff_resources(VERSION, SOURCE, "amd64", setup=True))
        for position, value in [(0x3C, 0xFFFFFFFF), (0x98 + 112 + 16, 0xFFFFFFF0), (512 + 20, 0x8FFFFFFF), (512 + 16, 0x80000010)]:
            image = bytearray(original)
            struct.pack_into("<I", image, position, value)
            with self.subTest(position=position), self.assertRaises(r.Rejected):
                r.inspect_pe(bytes(image))


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "source"
        self.root.mkdir()
        (self.root / "go.mod").write_text("module fixture\ngo 1.27.1\n")
        (self.root / "go.sum").write_text("")
        for relative in ["cmd/windows-service/main.go", "internal/fake/fake.go", "deploy/windows-setup/build-setup.py", "deploy/windows-setup/pe_resources.py", "deploy/windows-setup/verify-package.go"]:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture source\n")
        self.payload = self.root / "cmd/windows-service/setup_payload"
        self.payload.mkdir()
        for name, raw in {"service.exe": b"placeholder", "manifest.json": b"{}", "public-bootstrap.txt": b"none"}.items():
            (self.payload / name).write_bytes(raw)
        self.calls = []

    def fake_run(self, argv, root, **kwargs):
        self.calls.append((argv, kwargs))
        self.assertEqual(argv[0], "fixture-go")
        env = kwargs["env"]
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["CGO_ENABLED"], "0")
        if argv[1:] == ["env", "GOVERSION"]:
            return subprocess.CompletedProcess(argv, 0, "go1.27.1\n")
        if argv[1:] == ["env", "GOHOSTOS", "GOHOSTARCH"]:
            return subprocess.CompletedProcess(argv, 0, "linux\namd64\n")
        if argv[1:] == ["mod", "verify"]:
            return subprocess.CompletedProcess(argv, 0)
        if argv[1] == "run":
            self.assertEqual(env["GOOS"], "linux")
            self.assertEqual(env["GOARCH"], "amd64")
            if argv[-1] == "./deploy/windows-setup/verify-bootstrap":
                if kwargs.get("input") != b"public fixture":
                    raise subprocess.CalledProcessError(1, argv)
                return subprocess.CompletedProcess(argv, 0)
            manifest, image = map(Path, argv[-2:])
            self.assertEqual(json.loads(manifest.read_bytes())["sha256"], builder.sha256(image.read_bytes()))
            return subprocess.CompletedProcess(argv, 0)
        self.assertEqual(argv[1], "build")
        self.assertIn("-trimpath", argv)
        self.assertIn("-buildvcs=false", argv)
        self.assertIn("-mod=readonly", argv)
        setup = "-tags=tracebolt_setup" in argv
        root = Path(root)
        syso = root / "cmd/windows-service" / f'resource_windows_{env["GOARCH"]}.syso'
        payload = root / "cmd/windows-service/setup_payload"
        suffix = (payload / "service.exe").read_bytes() + (payload / "manifest.json").read_bytes() if setup else b""
        if setup and (payload / "public-bootstrap.txt").exists():
            suffix += (payload / "public-bootstrap.txt").read_bytes()
        image = fixture_pe(syso.read_bytes(), setup, suffix)
        destination = Path(argv[argv.index("-o") + 1])
        destination.write_bytes(image)
        return subprocess.CompletedProcess(argv, 0)

    def invoke(self, **kwargs):
        with patch.object(builder, "run", self.fake_run):
            return builder.build(self.root, self.base / "output", VERSION, SOURCE,
                                 ["amd64", "arm64"], "fixture-go", snapshot=True, **kwargs)

    def test_complete_artifacts_hashes_rebuild_and_no_source_mutation(self):
        before, _ = builder.source_inputs(self.root)
        result = self.invoke()
        after, _ = builder.source_inputs(self.root)
        self.assertEqual(before, after)
        self.assertEqual(result["sourceKind"], "uncommitted-snapshot")
        self.assertEqual(result["sourceCommitRole"], "base")
        self.assertFalse(result["nativeExecution"])
        self.assertTrue(result["repeatBuildIdentical"])
        self.assertEqual(len([item for item, _ in self.calls if "build" in item]), 8)
        output = self.base / "output"
        self.assertEqual(json.loads((output / "build-manifest.json").read_bytes()), result)
        for line in (output / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(builder.sha256((output / name).read_bytes()), digest)
        for arch in r.MACHINES:
            manifest = json.loads((output / f"setup-package-{arch}.json").read_bytes())
            service = output / f"tracebolt-{VERSION}-windows-{arch}-service.exe"
            self.assertEqual(manifest["sha256"], builder.sha256(service.read_bytes()))
        self.assertFalse(list(self.root.rglob("*.syso")))
        self.assertFalse(list(self.base.glob("tracebolt-windows-build-*")))

    def test_windows_filename_order_passes_actual_public_package_validator(self):
        spec = importlib.util.spec_from_file_location("setup_gate_for_builder", ROOT / "tests/windows_native_acceptance/run_setup_gui.py")
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        # Real filesystem reads/writes with Windows comparison semantics, even
        # on Linux. No Go process, Windows API, or executable is ever run.
        class WindowsOrderedPath(type(Path())):
            def __lt__(self, other):
                return PureWindowsPath(str(self)) < PureWindowsPath(str(other))
        original_iterdir = Path.iterdir
        def windows_iterdir(path):
            return (WindowsOrderedPath(p) for p in original_iterdir(path))
        with patch.object(builder, "run", self.fake_run), patch.object(builder, "git_source", return_value="clean-git-commit"), patch.object(builder, "exact_input_blobs", return_value={p: builder.git_blob_id(raw) for p, raw in builder.source_inputs(self.root)[1].items()}), patch.object(Path, "iterdir", windows_iterdir):
            builder.build(self.root, self.base / "output", gate.VERSION, SOURCE,
                          ["amd64"], "fixture-go")
        files = gate.read_public_package(self.base / "output")
        gate.validate_public_package(files, SOURCE)  # Includes the real PE verifier.
        names = files.keys() - {"SHA256SUMS"}
        paths = [PureWindowsPath(name) for name in names]
        legacy_order = [p.name for p in sorted(paths)]
        self.assertNotEqual(legacy_order, sorted(names))
        bad = dict(files)
        bad["SHA256SUMS"] = "".join(gate.digest(files[name]) + "  " + name + "\n" for name in legacy_order).encode("ascii")
        with self.assertRaises(gate.shared.Rejected):
            gate.validate_public_package(bad, SOURCE)
        self.assertEqual([p.name for p in sorted(paths, key=lambda p: p.name)], sorted(names))

    def test_package_manifest_binds_exact_payload(self):
        raw = b"opaque service bytes"
        first = builder.package_manifest(VERSION, SOURCE, "amd64", raw)
        second = builder.package_manifest(VERSION, SOURCE, "amd64", raw + b"x")
        self.assertNotEqual(first["sha256"], second["sha256"])
        self.assertEqual(set(first), {"schemaVersion", "version", "sourceCommit", "architecture", "sha256"})

    def test_public_bootstrap_is_validated_then_embedded_and_pinned(self):
        result = self.invoke(public_bootstrap=b"public fixture")
        self.assertEqual(result["publicBootstrapSHA256"], builder.sha256(b"public fixture"))
        self.assertEqual(result["distributionStatus"], "personalized-source-candidate-not-released")
        for arch in r.MACHINES:
            image = (self.base / "output" / f"Tracebolt-{VERSION}-windows-{arch}-Setup.exe").read_bytes()
            self.assertIn(b"public fixture", image)
        self.assertFalse((self.base / "output" / "public-bootstrap.txt").exists())

    def test_default_setup_contains_no_unrequested_personalization(self):
        result = self.invoke()
        self.assertNotIn("publicBootstrapSHA256", result)
        self.assertEqual(result["distributionStatus"], "source-candidate-not-released")
        (self.payload / "public-bootstrap.txt").write_bytes(b"previous public setup fixture")
        with patch.object(builder, "run") as run, self.assertRaisesRegex(r.Rejected, "--public-bootstrap"):
            builder.build(self.root, self.base / "second", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        run.assert_not_called()
        self.assertFalse((self.base / "second").exists())

    def test_stray_payload_files_or_directories_stop_before_build(self):
        for name, directory in [("old-note.log", False), ("old", True)]:
            with self.subTest(name=name):
                extra = self.payload / name
                if directory:
                    extra.mkdir()
                else:
                    extra.write_text("unrelated fixture")
                with patch.object(builder, "run") as run, self.assertRaisesRegex(r.Rejected, "three source placeholders"):
                    builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
                run.assert_not_called()
                self.assertFalse((self.base / "output").exists())
                extra.rmdir() if directory else extra.unlink()

    def test_missing_public_placeholder_stops_before_build(self):
        (self.payload / "public-bootstrap.txt").unlink()
        with self.assertRaisesRegex(r.Rejected, "three source placeholders"):
            self.invoke()
        self.assertFalse(self.calls)
        self.assertFalse((self.base / "output").exists())

    def test_invalid_bootstrap_never_produces_output(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke(public_bootstrap=b"unknown or secret fixture")
        self.assertFalse((self.base / "output").exists())
        self.assertFalse(list(self.base.glob("tracebolt-windows-build-*")))

    def test_oversize_bootstrap_is_rejected_before_build(self):
        with self.assertRaises(r.Rejected):
            self.invoke(public_bootstrap=b"x" * ((64 << 10) + 1))
        self.assertFalse((self.base / "output").exists())

    def test_repeat_mismatch_never_produces_output(self):
        normal = self.fake_run
        def changed(argv, root, **kwargs):
            value = normal(argv, root, **kwargs)
            if "-o" in argv and Path(argv[argv.index("-o") + 1]).name == "repeat.exe":
                with Path(argv[argv.index("-o") + 1]).open("ab") as stream:
                    stream.write(b"changed")
            return value
        with patch.object(builder, "run", changed), self.assertRaisesRegex(r.Rejected, "Repeated build"):
            builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        self.assertFalse((self.base / "output").exists())

    def test_source_drift_never_produces_output(self):
        normal = self.fake_run
        def changed(argv, root, **kwargs):
            value = normal(argv, root, **kwargs)
            if "build" in argv:
                (self.root / "internal/fake/fake.go").write_text("changed source\n")
            return value
        with patch.object(builder, "run", changed), self.assertRaisesRegex(r.Rejected, "Source changed"):
            builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        self.assertFalse((self.base / "output").exists())

    def test_existing_or_inside_output_fails_before_compiling(self):
        (self.base / "output").mkdir()
        with patch.object(builder, "run") as call, self.assertRaises(r.Rejected):
            builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        call.assert_not_called()
        with self.assertRaises(r.Rejected):
            builder.build(self.root, self.root / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)

    @unittest.skipIf(os.name == "nt", "Windows nonprivileged symlink creation is unavailable")
    def test_source_links_rejected(self):
        (self.root / "internal/link.go").symlink_to(self.root / "go.mod")
        with self.assertRaises(r.Rejected):
            builder.source_inputs(self.root)

    def test_source_resource_objects_rejected(self):
        (self.root / "cmd/windows-service/stale.syso").write_bytes(b"object")
        with self.assertRaises(r.Rejected):
            builder.source_inputs(self.root)

    def test_exact_build_rejects_ignored_source_input_before_read_or_build(self):
        # git status deliberately excludes ignored files, even with --untracked-files=all.
        def git(*args):
            return subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)
        (self.root / ".gitignore").write_text("*.log\n")
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=Setup fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        source = git("rev-parse", "HEAD").stdout.decode().strip()
        ignored = self.root / "internal/fake/local.log"
        ignored.write_text("inert local note")
        self.assertFalse(git("status", "--porcelain", "--untracked-files=all").stdout)
        read = Path.read_bytes
        run = builder.run
        def observed_read(path):
            self.assertNotEqual(path, ignored, "ignored input was read into the source snapshot")
            return read(path)
        def guarded_run(argv, root, **kwargs):
            self.assertEqual(argv[0], "git", "compilation must not start")
            return run(argv, root, **kwargs)
        with patch.object(Path, "read_bytes", observed_read), patch.object(builder, "run", guarded_run):
            with self.assertRaisesRegex(r.Rejected, "source paths"):
                builder.build(self.root, self.base / "output", VERSION, source, ["amd64"], "fixture-go")
        self.assertFalse((self.base / "output").exists())
        # A reviewed, explicitly tracked file with that suffix is not excluded.
        git("add", "-f", "internal/fake/local.log")
        git("-c", "user.name=Setup fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "review fixture")
        tracked = builder.exact_input_blobs(self.root, git("rev-parse", "HEAD").stdout.decode().strip())
        _, contents = builder.source_inputs(self.root, tracked)
        self.assertEqual(contents["internal/fake/local.log"], b"inert local note")

    def test_exact_source_uses_only_pinned_blob_bytes_even_if_git_status_is_clean(self):
        def git(*args):
            return subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)
        target = self.root / "internal/fake/fake.go"
        target.write_bytes(b"original source\n")
        git("init", "-q")
        # Pin LF in the repository, independent of this fixture host's Git config.
        (self.root / ".gitattributes").write_bytes(b"*.go text eol=lf\n")
        git("add", ".")
        git("-c", "user.name=Setup fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
        source = git("rev-parse", "HEAD").stdout.decode().strip()
        tracked = builder.exact_input_blobs(self.root, source)
        git("update-index", "--assume-unchanged", "internal/fake/fake.go")
        target.write_bytes(b"changed source\n")
        self.assertFalse(git("status", "--porcelain", "--untracked-files=all").stdout)
        with self.assertRaisesRegex(r.Rejected, "committed bytes"):
            builder.source_inputs(self.root, tracked)
        # Git for Windows can check out the same source as CRLF. The build and
        # public manifest must use the committed bytes, not expanded bytes.
        target.write_bytes(b"original source\r\n")
        entries, contents = builder.source_inputs(self.root, tracked)
        path = "internal/fake/fake.go"
        self.assertEqual(contents[path], b"original source\n")
        self.assertIn({"path": path, "size": len(contents[path]), "sha256": builder.sha256(contents[path])}, entries)

    def test_source_manifest_sorts_exact_spelled_slash_paths_on_every_host(self):
        # A dotted sibling sorts before '/', not after the directory component.
        (self.root / "internal/fake.go").write_text("inert source")
        (self.root / "internal/fake/README.md").write_text("inert readme")
        entries, _ = builder.source_inputs(self.root)
        paths = [entry["path"] for entry in entries]
        self.assertEqual(paths, sorted(paths))
        class WindowsOrderedPath(type(Path())):
            def __lt__(self, other):
                return PureWindowsPath(str(self)) < PureWindowsPath(str(other))
        with patch.object(builder, "Path", WindowsOrderedPath):
            windows_entries, _ = builder.source_inputs(WindowsOrderedPath(self.root))
        self.assertEqual(builder.canonical_json(entries), builder.canonical_json(windows_entries))

    def test_exact_git_source_requires_matching_clean_root(self):
        def git(argv, root, **kwargs):
            values = {tuple(["git", "rev-parse", "--show-toplevel"]): str(self.root),
                      tuple(["git", "rev-parse", "HEAD"]): SOURCE,
                      tuple(["git", "status", "--porcelain", "--untracked-files=all"]): b""}
            return subprocess.CompletedProcess(argv, 0, values[tuple(argv)])
        with patch.object(builder, "run", git):
            self.assertEqual(builder.git_source(self.root, SOURCE, False), "clean-git-commit")
            with self.assertRaises(r.Rejected):
                builder.git_source(self.root, "b" * 40, False)
        def dirty(argv, root, **kwargs):
            result = git(argv, root, **kwargs)
            if "status" in argv:
                result.stdout = b"?? untracked.go\n"
            return result
        with patch.object(builder, "run", dirty), self.assertRaisesRegex(r.Rejected, "clean checkout"):
            builder.git_source(self.root, SOURCE, False)

    def test_snapshot_mode_never_claims_exact_commit(self):
        with patch.object(builder, "run") as run:
            self.assertEqual(builder.git_source(self.root, SOURCE, True), "uncommitted-snapshot")
        run.assert_not_called()
        with self.assertRaises(r.Rejected):
            builder.git_source(self.root, "a" * 39, True)

    def test_payload_validator_rejection_blocks_package(self):
        normal = self.fake_run
        def rejected(argv, root, **kwargs):
            if argv[1] == "run":
                raise subprocess.CalledProcessError(1, argv)
            return normal(argv, root, **kwargs)
        with patch.object(builder, "run", rejected), self.assertRaises(subprocess.CalledProcessError):
            builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        self.assertFalse((self.base / "output").exists())
        self.assertFalse(any("-tags=tracebolt_setup" in argv for argv, _ in self.calls))

    def test_wrong_toolchain_stops_before_compilation(self):
        with patch.object(builder, "run", return_value=subprocess.CompletedProcess([], 0, "go1.26.0\n")) as run, self.assertRaisesRegex(r.Rejected, "exact Go version"):
            builder.build(self.root, self.base / "output", VERSION, SOURCE, ["amd64"], "fixture-go", snapshot=True)
        self.assertEqual(run.call_count, 1)
        self.assertFalse((self.base / "output").exists())

    def test_ci_has_no_signing_publication_or_native_execution(self):
        workflow = (ROOT / ".github/workflows/windows-setup-build.yml").read_text()
        self.assertIn("contents: read", workflow)
        self.assertIn("runs-on: ubuntu-24.04", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("id-token:", workflow)
        self.assertNotIn("attestations:", workflow)
        self.assertNotIn("workflow_dispatch:", workflow)
        self.assertNotIn("gh release", workflow)
        self.assertNotIn("Start-Process", workflow)

    def test_no_ambient_go_build_flags(self):
        with patch.dict(os.environ, {"GOFLAGS": "-toolexec=untrusted", "GOENV": "host-env", "GOEXPERIMENT": "x", "GOWORK": "/arbitrary"}):
            env = builder.isolated_environment("arm64")
        self.assertEqual(env["GOFLAGS"], "")
        self.assertEqual(env["GOENV"], "off")
        self.assertEqual(env["GOWORK"], "off")
        self.assertEqual(env["GOEXPERIMENT"], "")


if __name__ == "__main__":
    unittest.main()

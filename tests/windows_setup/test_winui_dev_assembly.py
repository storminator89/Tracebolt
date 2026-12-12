"""Inert byte fixtures for the development ZIP verifier. No PE is executed."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("winui_dev_assembly", ROOT / "deploy/windows-winui/assemble-dev-package.py")
asm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asm)
REV = "a" * 40
BUILDER = "b" * 64
RESOURCE = 0x1000
RAW = 0x200


def fake_pe(machine=0x8664, kind="runtime", *, elevated=False, manifest_elements=b"", resources=b"",
            export=b"TBSetupExchange", clr_flags=1):
    """Enough DOS/COFF/section bytes to exercise a verifier, not a runnable PE."""
    data = bytearray(max(0x900, RAW + 0x300 + len(manifest_elements)))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    header, opt_size = 0x98, 240
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 1, 0, 0, 0, opt_size, 0 if kind in ("app", "managed") else 0x2000)
    pe32 = machine == 0x14C
    directory_table = header + (96 if pe32 else 112)
    struct.pack_into("<H", data, header, 0x10B if pe32 else 0x20B)
    struct.pack_into("<H", data, header + 68, 2 if kind in ("app", "managed") else 3)
    struct.pack_into("<I", data, directory_table - 4, 16)
    struct.pack_into("<8sIIII", data, header + opt_size, b".fixture", len(data) - RAW, RESOURCE, len(data) - RAW, RAW)

    def directory(index, address, length):
        struct.pack_into("<II", data, directory_table + 8 * index, address, length)

    if kind == "app":
        level = b"requireAdministrator" if elevated else b"asInvoker"
        manifest = (b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
                    b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>'
                    b'<requestedExecutionLevel level="' + level + b'" uiAccess="false"/>'
                    b'</requestedPrivileges></security></trustInfo>' + manifest_elements + b'</assembly>')
        directory(2, RESOURCE, max(0x300, 88 + len(manifest)))
        for off, identity, value in ((0, 24, 0x80000018), (24, 1, 0x80000030), (48, 0x0409, 72)):
            struct.pack_into("<IIHHHHII", data, RAW + off, 0, 0, 0, 0, 0, 1, identity, value)
        struct.pack_into("<IIII", data, RAW + 72, RESOURCE + 88, len(manifest), 65001, 0)
        data[RAW + 88:RAW + 88 + len(manifest)] = manifest
    elif kind == "core":
        directory(0, RESOURCE, 0x140)
        struct.pack_into("<IIHHIIIIIII", data, RAW, 0, 0, 0, 0, 0, 1, 1, 1,
                         RESOURCE + 40, RESOURCE + 44, RESOURCE + 48)
        # Data/table/empty filler only; the whole fixture contains no code.
        struct.pack_into("<IIH", data, RAW + 40, RESOURCE + 0x200, RESOURCE + 80, 0)
        data[RAW + 80:RAW + 81 + len(export)] = export + b"\0"
    elif kind == "managed":
        directory(14, RESOURCE, 72)
        struct.pack_into("<IHHII", data, RAW, 72, 2, 5, RESOURCE + 128, 32)
        struct.pack_into("<I", data, RAW + 16, clr_flags)
        struct.pack_into("<II", data, RAW + 24, RESOURCE + 256 if resources else 0, len(resources))
        data[RAW + 128:RAW + 132] = b"BSJB"
        data[RAW + 256:RAW + 256 + len(resources)] = resources
    return bytes(data)


class DevAssembly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="winui-assembly-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.publish, self.core = self.root / "publish", self.root / "core"
        self.rid, self.machine = "win-x64", 0x8664
        self.output = self.root / "output"
        self.create_fixtures()

    def create_fixtures(self):
        self.publish.mkdir(exist_ok=True)
        target = self.core / self.rid
        target.mkdir(parents=True, exist_ok=True)
        for name, data in (
            (asm.HOST + ".exe", fake_pe(self.machine, "app")),
            (asm.HOST + ".dll", fake_pe(self.machine, "managed")),
            ("coreclr.dll", fake_pe(self.machine)),
            ("hostfxr.dll", fake_pe(self.machine)),
            ("hostpolicy.dll", fake_pe(self.machine)),
            ("Microsoft.UI.Xaml.dll", fake_pe(self.machine)),
            (asm.HOST + ".deps.json", json.dumps({"runtimeTarget": {"name": ".NETCoreApp,Version=v10.0/" + self.rid}}).encode()),
            (asm.HOST + ".runtimeconfig.json", b'{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.9"}]}}'),
        ):
            (self.publish / name).write_bytes(data)
        for name in sorted(asm.APP_XBF):
            (self.publish / name).write_bytes(b"fixture-XBF")
        (self.publish / "Custom-Resources.pri").write_bytes(b"fixture-PRI")
        (self.publish / "EmptyRuntimeFolder").mkdir(exist_ok=True)
        (self.publish / "EmptyNotice.txt").touch()
        data = fake_pe(self.machine, "core")
        (target / asm.CORE).write_bytes(data)
        (target / "Tracebolt.Setup.Core.h").write_text("int TBSetupExchange(void);", encoding="utf-8")
        self.core_manifest = {
            "schema": "tracebolt.winui-development-core-build.v1",
            "status": "unsigned-development-bridge-not-an-installer",
            "sourceKind": "clean-git-commit", "nativeExecution": False, "sourceCommit": REV,
            "builderSha256": BUILDER, "sourceInputsSHA256": "c" * 64,
            "targets": {self.rid: {
                "machine": asm.ARCHES[self.rid][1], "export": "TBSetupExchange",
                "dllSha256": asm.sha(data), "serviceSha256": "d" * 64,
            }},
        }
        self.write_core_manifest()

    def write_core_manifest(self):
        (self.core / "BUILD.json").write_bytes(asm.json_bytes(self.core_manifest))

    def assemble(self, output=None):
        asm.assemble(self.publish, self.core, output or self.output, REV, self.rid, BUILDER)

    def archive(self, output=None):
        return (output or self.output) / f"tracebolt-winui-dev-{self.rid}.zip"

    def refuse(self, pattern):
        with self.assertRaisesRegex(asm.Refused, pattern):
            self.assemble()
        self.assertFalse(self.output.exists(), "failure left an apparent output kit")

    def test_exact_head_kit_is_deterministic_and_keeps_runtime_layout(self):
        self.assemble()
        other = self.root / "repeat"
        self.assemble(other)
        self.assertEqual(self.archive().read_bytes(), self.archive(other).read_bytes())
        digest = hashlib.sha256(self.archive().read_bytes()).hexdigest()
        self.assertEqual((self.output / "SHA256SUMS").read_text(), f"{digest}  {self.archive().name}\n")
        with ZipFile(self.archive()) as archive:
            payload = json.loads(archive.read(asm.EVIDENCE))
            self.assertEqual(payload["sourceCommit"], REV)
            self.assertEqual(payload["requestedExecutionLevel"], "asInvoker")
            self.assertFalse(payload["nativeExecution"])
            self.assertFalse(payload["xamlLoadVerified"])
            self.assertEqual(payload["resourceEvidence"]["appXbf"], ["App.xbf", "MainWindow.xbf"])
            self.assertIn("Custom-Resources.pri", payload["resourceEvidence"]["publishedPriOrXbf"])
            self.assertNotIn("Tracebolt.Setup.Core.h", archive.namelist())
            self.assertIn("EmptyRuntimeFolder/", archive.namelist())
            self.assertEqual(archive.read("EmptyNotice.txt"), b"")
            self.assertIn(b"Do not elevate", archive.read(asm.WARNING))
            for name, evidence in payload["files"].items():
                data = archive.read(name)
                self.assertEqual(evidence, {"bytes": len(data), "sha256": asm.sha(data)})
            self.assertEqual(archive.read(asm.CORE), (self.core / self.rid / asm.CORE).read_bytes())

    def test_arm64_supported_and_embedded_resource_evidence_is_separate(self):
        self.rid, self.machine = "win-arm64", 0xAA64
        self.create_fixtures()
        (self.publish / "Custom-Resources.pri").unlink()
        data = b"bounded fixture resource region"
        (self.publish / (asm.HOST + ".dll")).write_bytes(fake_pe(self.machine, "managed", resources=data))
        self.assemble()
        with ZipFile(self.archive()) as archive:
            result = json.loads(archive.read(asm.EVIDENCE))
            self.assertEqual(result["machine"], "ARM64")
            self.assertEqual(result["resourceEvidence"], {
                "appXbf": ["App.xbf", "MainWindow.xbf"], "publishedPriOrXbf": ["App.xbf", "MainWindow.xbf"],
                "managedResourceDirectory": {"bytes": len(data), "sha256": asm.sha(data)},
            })

    def test_native_only_dll_with_managed_filename_is_refused(self):
        (self.publish / (asm.HOST + ".dll")).write_bytes(fake_pe(self.machine, "runtime"))
        with self.assertRaisesRegex(asm.Refused, "CLR assembly header"):
            self.assemble()

    def test_managed_assembly_must_run_in_the_selected_64_bit_host(self):
        app = self.publish / (asm.HOST + ".dll")
        for machine, flags in ((0xAA64, 1), (0x14C, 3), (0x14C, 0), (0x8664, 3)):
            with self.subTest(machine=machine, flags=flags):
                app.write_bytes(fake_pe(machine, "managed", clr_flags=flags))
                self.refuse("managed assembly.*architecture")
        # AnyCPU produces an IL-only PE32 assembly even on a 64-bit target.
        app.write_bytes(fake_pe(0x14C, "managed"))
        self.assemble()

    def test_non_single_file_publish_requires_matching_dotnet_host_libraries(self):
        for name in ("hostfxr.dll", "hostpolicy.dll"):
            with self.subTest(name=name):
                library = self.publish / name
                library.unlink()
                self.refuse("missing.*self-contained runtime.*" + name)
                library.write_bytes(fake_pe(0xAA64))
                self.refuse(name + " does not match")
                library.write_bytes(fake_pe(self.machine))

    def test_core_commit_kind_digest_and_builder_are_enforced(self):
        for field, wrong, pattern in (
            ("sourceCommit", "e" * 40, "exact checkout"),
            ("sourceKind", "uncommitted-snapshot", "exact-head"),
            ("builderSha256", "f" * 64, "reviewed builder"),
            ("nativeExecution", True, "exact-head"),
        ):
            with self.subTest(field=field):
                old = self.core_manifest[field]
                self.core_manifest[field] = wrong
                self.write_core_manifest()
                self.refuse(pattern)
                self.core_manifest[field] = old
        self.core_manifest["targets"][self.rid]["dllSha256"] = "0" * 64
        self.write_core_manifest()
        self.refuse("recorded build digest")

    def test_wrong_bridge_export_or_machine_even_with_matching_digest(self):
        for data, pattern in ((fake_pe(0xAA64, "core"), "architecture"),
                              (fake_pe(self.machine, "core", export=b"TBWrong"), "expected TBSetupExchange")):
            with self.subTest(pattern=pattern):
                (self.core / self.rid / asm.CORE).write_bytes(data)
                self.core_manifest["targets"][self.rid]["dllSha256"] = asm.sha(data)
                self.write_core_manifest()
                self.refuse(pattern)

    def test_refuses_duplicate_core_evidence(self):
        before = (self.core / "BUILD.json").read_bytes()
        (self.core / "BUILD.json").write_bytes(b'{"sourceCommit":"' + REV.encode() + b'",' + before[1:])
        self.refuse("unambiguous JSON")

    def test_host_uac_and_runtime_architecture_checks(self):
        app = self.publish / (asm.HOST + ".exe")
        app.write_bytes(fake_pe(self.machine, "app", elevated=True))
        self.refuse("does not declare asInvoker")
        app.write_bytes(fake_pe(0xAA64, "app"))
        self.refuse("architecture")
        app.write_bytes(fake_pe(self.machine, "app"))
        (self.publish / "coreclr.dll").write_bytes(fake_pe(0xAA64))
        self.refuse("coreclr.dll does not match")

    def test_self_contained_sdk_sized_manifest_keeps_uac_checks(self):
        elements = (b'<file name="Microsoft.UI.Xaml.dll" xmlns="urn:schemas-microsoft-com:asm.v3">'
                    + b''.join(
                        f'<activatableClass xmlns="urn:schemas-microsoft-com:winrt.v1" '
                        f'name="Fixture.Windows.Framework.Component{index:04}" threadingModel="both"/>'.encode("ascii")
                        for index in range(900)
                    ) + b'</file>')
        for machine in (0x8664, 0xAA64):
            with self.subTest(machine=machine):
                image = asm.PE(fake_pe(machine, "app", manifest_elements=elements), "SDK-sized fixture")
                image.native(machine, dll=False)
                self.assertGreater(len(image.manifests()[0]), 65536)
                image.as_invoker()
                elevated = asm.PE(fake_pe(machine, "app", elevated=True, manifest_elements=elements), "Elevated fixture")
                with self.assertRaisesRegex(asm.Refused, "does not declare asInvoker"):
                    elevated.as_invoker()

    def test_manifest_is_still_nonempty_and_bounded(self):
        app = self.publish / (asm.HOST + ".exe")
        oversized = b" " * asm.MAX_MANIFEST_BYTES
        app.write_bytes(fake_pe(self.machine, "app", manifest_elements=oversized))
        self.refuse(f"limit {asm.MAX_MANIFEST_BYTES}")
        empty = bytearray(fake_pe(self.machine, "app"))
        struct.pack_into("<I", empty, RAW + 76, 0)
        app.write_bytes(empty)
        self.refuse("empty manifest leaf")

    def test_neither_framework_pri_nor_empty_xbf_proves_app_resources(self):
        (self.publish / "MainWindow.xbf").write_bytes(b"")
        (self.publish / "Microsoft.UI.Xaml.pri").write_bytes(b"fixture runtime resources")
        self.refuse("App XAML resources missing")

    def test_missing_root_app_view_cannot_be_replaced_by_managed_blob(self):
        (self.publish / (asm.HOST + ".dll")).write_bytes(
            fake_pe(self.machine, "managed", resources=b"unrelated CLR resource"))
        (self.publish / "Views").mkdir()
        for name in sorted(asm.APP_XBF):
            with self.subTest(name=name):
                original = self.publish / name
                nested = self.publish / "Views" / name
                original.rename(nested)
                self.refuse("App XAML resources missing")
                nested.rename(original)

    def test_refuses_wrong_deps_and_framework_dependent_publish(self):
        deps = self.publish / (asm.HOST + ".deps.json")
        prior = deps.read_bytes()
        deps.write_bytes(b'{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0/win-arm64"}}')
        self.refuse("wrong runtime architecture")
        deps.write_bytes(prior)
        (self.publish / (asm.HOST + ".runtimeconfig.json")).write_bytes(b'{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App"}}}')
        self.refuse("not self-contained")

    def test_shadow_names_and_path_escape_are_refused(self):
        (self.publish / "Views").mkdir()
        candidates = [self.publish / "Views/tracebolt.setup.core.DLL", self.publish / (asm.HOST + ".exe.manifest")]
        for path in candidates:
            with self.subTest(path=path.name):
                path.write_bytes(b"shadow")
                self.refuse("shadowing Windows")
                path.unlink()
        try:
            (self.publish / "Views/external.txt").symlink_to(self.core / "BUILD.json")
        except OSError as err:
            self.skipTest(f"symbolic links are unavailable: {err}")
        self.refuse("linked publish tree")

    def test_bad_existing_or_nested_output_does_not_modify_inputs(self):
        self.output.mkdir()
        notice = self.output / "untouched"
        notice.write_bytes(b"sentinel")
        with self.assertRaisesRegex(asm.Refused, "new canonical"):
            self.assemble()
        self.assertEqual(notice.read_bytes(), b"sentinel")
        with self.assertRaisesRegex(asm.Refused, "not nested"):
            self.assemble(self.publish / "output")

    def test_rev_is_checked_against_git_not_just_core_metadata(self):
        with patch.object(asm.subprocess, "check_output", side_effect=[str(ROOT) + "\n", "f" * 40, ""]):
            with self.assertRaisesRegex(asm.Refused, "exact requested commit"):
                asm.checked_revision(REV)

    def test_builder_digest_uses_tracked_octets_and_runtime_case_is_preserved(self):
        builder = b"fixture source with LF\n"
        with patch.object(asm.subprocess, "check_output", side_effect=[str(ROOT) + "\n", REV + "\n", "", builder]) as process:
            self.assertEqual(asm.checked_revision(REV), asm.sha(builder))
            self.assertIn(f"{REV}:deploy/windows-winui/build-dev-core.py", process.call_args.args[0])
        (self.publish / "Microsoft.UI.Xaml.dll").rename(self.publish / "temp-runtime.dll")
        (self.publish / "temp-runtime.dll").rename(self.publish / "Microsoft.ui.xaml.dll")
        self.assemble()
        with ZipFile(self.archive()) as archive:
            self.assertIn("Microsoft.ui.xaml.dll", archive.namelist())


if __name__ == "__main__":
    unittest.main()

"""Inert source-artifact tests; these never publish, enroll, or install."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        names = ('windows-rust.zip', 'tracebolt-windows-agent.exe', 'manager-linux-amd64.tar.gz')
        self.fixtures = {name: ('inert synthetic ' + name).encode() for name in names}
        for name, raw in self.fixtures.items():
            (self.directory / name).write_bytes(raw)
        self.commit = 'a' * 40
        self.report = self.directory / 'windows-rust-native.json'
        self.manifest = self.directory / 'release-manifest.json'
        self.proof = {key: True for key in (
            'packagedArtifact', 'install', 'activated', 'mutualTLS', 'nativeMetrics', 'localReceipt',
            'boundedStop', 'restart', 'removal', 'localReceiptPresent', 'localReceiptAtLeastPeerSequence',
            'localAttemptAccepted')}
        self.proof.update(schemaVersion='tracebolt.rust-native-acceptance.v1', status='passed', platform='windows',
                          sourceCommit=self.commit, workflowRunId='123', stopMilliseconds=24999, rebootTested=False,
                          productionLinuxManager=False, packageSHA256=hashlib.sha256(self.fixtures[names[0]]).hexdigest(),
                          executableSHA256=hashlib.sha256(self.fixtures[names[1]]).hexdigest())
        self.report.write_text(json.dumps(self.proof))

    def generate(self):
        return subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'deploy/windows-rust/write-release-manifest.py'),
                               str(self.directory), self.commit, '123', str(self.report)], capture_output=True)

    def test_exact_components_contract_and_unchanged_artifact_bytes(self):
        directory, fixtures, commit = self.directory, self.fixtures, self.commit
        # PowerShell may produce a BOM/CRLF. The digest identifies the original bytes.
        self.report.write_bytes(('\ufeff' + json.dumps(self.proof) + '\r\n').encode())
        self.assertEqual(self.generate().returncode, 0)
        value = json.loads(self.manifest.read_text())
        self.assertEqual(value['nativeAcceptanceReport'], {
            'artifact': 'tracebolt-rust-windows-native-evidence', 'file': self.report.name,
            'sha256': hashlib.sha256(self.report.read_bytes()).hexdigest()})
        self.assertEqual(value['components'], {'managerSourceCommit': commit, 'frontendSourceCommit': commit,
                                               'agentSourceCommit': commit, 'agentProfile': 'rust-windows-basic-v1'})
        self.assertEqual(value['compatibility'], {
            'path': '/v1/windows/rust-basic-capabilities',
            'schemaVersion': 'tracebolt.rust-basic-manager-capabilities.v1',
            'enrollmentProtocol': 'tracebolt.enrollment.v2',
            'telemetryFrame': 'tracebolt.agent-telemetry.windows.v1',
            'receiptSchema': 'tracebolt.agent-receipt.v1',
            'requiredAutomaticRegistration': True, 'checkBeforePersistentInitialization': True})
        self.assertEqual(value['profile'], 'windows-inventory-v1')
        for artifact in value['artifacts']:
            raw = fixtures[artifact['name']]
            self.assertEqual(artifact['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(artifact['bytes'], len(raw))
            self.assertEqual((directory / artifact['name']).read_bytes(), raw)

    def test_rejects_wrong_or_incomplete_evidence_without_writing_manifest(self):
        for key, bad in [('status', 'failed'), ('sourceCommit', 'b' * 40), ('workflowRunId', '122'),
                         ('platform', 'linux'), ('schemaVersion', 'other'),
                         ('packageSHA256', '0' * 64), ('executableSHA256', '0' * 64),
                         ('restart', False), ('install', 1), ('localReceipt', None), ('localReceiptPresent', False),
                         ('stopMilliseconds', True), ('stopMilliseconds', -1), ('stopMilliseconds', 25000),
                         ('productionLinuxManager', True), ('rebootTested', 0)]:
            with self.subTest(key=key, bad=bad):
                self.report.write_text(json.dumps({**self.proof, key: bad}))
                self.assertNotEqual(self.generate().returncode, 0)
                self.assertFalse(self.manifest.exists())
        partial = self.proof.copy()
        del partial['activated']
        for raw in (None, b'', b'[', json.dumps(partial).encode(), b' ' * 8193,
                    ('{"status":"passed",' + json.dumps(self.proof)[1:]).encode()):
            with self.subTest(case=len(raw) if raw is not None else 'missing'):
                if raw is None:
                    self.report.unlink()
                else:
                    self.report.write_bytes(raw)
                self.assertNotEqual(self.generate().returncode, 0)
                self.assertFalse(self.manifest.exists())

    def test_mismatched_release_bytes_rejected(self):
        for name in ('windows-rust.zip', 'tracebolt-windows-agent.exe'):
            with self.subTest(name=name):
                path = self.directory / name
                path.write_bytes(self.fixtures[name] + b'-changed')
                self.assertNotEqual(self.generate().returncode, 0)
                self.assertFalse(self.manifest.exists())
                path.write_bytes(self.fixtures[name])


if __name__ == '__main__':
    unittest.main()

"""Bind the candidate's unchanged package bytes to one source and CI run."""
import hashlib
import json
import pathlib
import re
import sys

release = pathlib.Path(sys.argv[1])
commit, run, report_path = sys.argv[2:]
PASS_FLAGS = ('packagedArtifact', 'install', 'activated', 'mutualTLS', 'nativeMetrics',
              'localReceipt', 'boundedStop', 'restart', 'removal',
              'localReceiptPresent', 'localReceiptAtLeastPeerSequence', 'localAttemptAccepted')


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate report field')
        result[key] = value
    return result


def native_proof(artifacts):
    # This is a same-run consistency check, not a publisher signature. Never
    # copy free-form diagnostic values from a report into the public manifest.
    with open(report_path, 'rb') as handle:
        raw = handle.read(8193)
    if not 0 < len(raw) <= 8192:
        raise ValueError('invalid report size')
    report = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    sums = {asset['name']: asset['sha256'] for asset in artifacts}
    if (not isinstance(report, dict)
        or report.get('schemaVersion') != 'tracebolt.rust-native-acceptance.v1'
        or report.get('status') != 'passed' or report.get('platform') != 'windows'
        or report.get('sourceCommit') != commit or report.get('workflowRunId') != run
        or report.get('packageSHA256') != sums['windows-rust.zip']
        or report.get('executableSHA256') != sums['tracebolt-windows-agent.exe']
        or not all(report.get(key) is True for key in PASS_FLAGS)
        or not all(report.get(key) is False for key in ('rebootTested', 'productionLinuxManager'))
        or type(report.get('stopMilliseconds')) is not int or not 0 <= report['stopMilliseconds'] < 25000):
        raise ValueError('incomplete or mismatched native report')
    return {'artifact': 'tracebolt-rust-windows-native-evidence',
            'file': 'windows-rust-native.json', 'sha256': hashlib.sha256(raw).hexdigest()}


if not re.fullmatch(r'[0-9a-f]{40}', commit) or not re.fullmatch(r'[1-9][0-9]{0,19}', run):
    raise SystemExit('invalid source or workflow identity')
artifacts = []
for name, platform in [('windows-rust.zip', 'windows-amd64'),
                       ('tracebolt-windows-agent.exe', 'windows-amd64'),
                       ('manager-linux-amd64.tar.gz', 'linux-amd64')]:
    sha256 = hashlib.sha256()
    size = 0
    with (release / name).open('rb') as handle:
        while chunk := handle.read(1 << 20):
            sha256.update(chunk)
            size += len(chunk)
    artifacts.append({'name': name, 'platform': platform, 'sha256': sha256.hexdigest(), 'bytes': size})
try:
    proof = native_proof(artifacts)
except (OSError, ValueError, RecursionError):
    raise SystemExit('native acceptance evidence missing, invalid, or mismatched') from None
manifest = {
    'schemaVersion': 'tracebolt.integrated-rust-test-release.v1',
    'sourceCommit': commit,
    'components': {'managerSourceCommit': commit, 'frontendSourceCommit': commit,
                   'agentSourceCommit': commit, 'agentProfile': 'rust-windows-basic-v1'},
    'compatibility': {
        'path': '/v1/windows/rust-basic-capabilities',
        'schemaVersion': 'tracebolt.rust-basic-manager-capabilities.v1',
        'enrollmentProtocol': 'tracebolt.enrollment.v2',
        'telemetryFrame': 'tracebolt.agent-telemetry.windows.v1',
        'receiptSchema': 'tracebolt.agent-receipt.v1',
        'requiredAutomaticRegistration': True,
        'checkBeforePersistentInitialization': True,
    },
    'workflowRun': f'https://github.com/storminator89/Tracebolt/actions/runs/{run}',
    'artifacts': artifacts,
    'nativeAcceptanceReport': proof,
    'profile': 'windows-inventory-v1',
    'collectorSubset': ['cpu', 'physical-memory', 'system-volume-capacity', 'uptime'],
    'enrollment': {'mode': 'automatic-pending-operator-approval', 'transport': 'tls', 'renewal': False},
    'evidence': ['rust-contract-tests', 'go-enrollment-api-tests', 'linux-manager-frontend-build',
                 'windows-server-2025-installed-service-protocol-fixture'],
    'openGates': ['real-linux-manager-browser-end-to-end', 'windows-11-native', 'os-reboot',
                  'certificate-renewal', 'upgrade-repair', 'authenticode-signing'],
}
(release / 'release-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')

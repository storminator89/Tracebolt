"""Source-only checks; no GitHub, runner, native setup or release side effects."""
from pathlib import Path
import re
import unittest

WORKFLOW = Path(__file__).resolve().parents[2] / '.github/workflows/windows-rust.yml'


class RustPublicationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text()
        self.header, jobs = self.workflow.split('\njobs:\n', 1)
        sections = re.split(r'^  ([a-z-]+):\s*$', jobs, flags=re.MULTILINE)
        self.jobs = dict(zip(sections[1::2], sections[2::2]))

    def test_pr_and_main_still_build_without_publication(self):
        triggers = self.header.split('\non:\n', 1)[1].split('\nconcurrency:', 1)[0]
        self.assertIn("  push:\n    branches: ['main',", triggers)
        self.assertIn("  pull_request:\n    paths:", triggers)
        self.assertNotIn('pull_request_target:', triggers)
        self.assertIn("permissions:\n  contents: read", self.header)
        self.assertEqual(self.jobs.keys(), {'contracts', 'manager-package', 'windows-package', 'publish'})
        for job in ('contracts', 'manager-package', 'windows-package'):
            with self.subTest(job=job):
                self.assertNotRegex(self.jobs[job], r'(?m)^    (if|needs):')
                self.assertNotIn('contents: write', self.jobs[job])
                self.assertNotIn('gh release', self.jobs[job])
        self.assertIn('actions/upload-artifact@', self.jobs['manager-package'])
        self.assertIn('actions/upload-artifact@', self.jobs['windows-package'])

    def test_only_an_explicit_main_dispatch_can_publish(self):
        inputs = self.header.split('  workflow_dispatch:\n', 1)[1].split('  push:\n', 1)[0]
        opt_in = re.search(r'(?m)^      publish_prerelease:\n((?:^        [^\n]+\n)+)', inputs)
        self.assertIsNotNone(opt_in)
        for line in ('type: boolean', 'required: true', 'default: false'):
            self.assertIn(f'        {line}\n', opt_in[1])
        publish = self.jobs['publish']
        guard = re.search(r'^    if: >-\n\s*\$\{\{\s*(.*?)\s*\}\}\s*$', publish, re.S | re.M)
        self.assertIsNotNone(guard)
        self.assertEqual(re.split(r'\s*&&\s*', guard[1]), [
            "github.event_name == 'workflow_dispatch'",
            "github.ref == 'refs/heads/main'",
            "github.repository == 'storminator89/Tracebolt'",
            "github.run_attempt == '1'",
            'inputs.publish_prerelease == true',
        ])
        self.assertIn('needs: [contracts, manager-package, windows-package]', publish)
        self.assertIn('contents: write', publish)
        self.assertIn('gh release create', publish)
        self.assertEqual(self.workflow.count('contents: write'), 1)
        self.assertEqual(self.workflow.count('gh release create'), 1)


if __name__ == '__main__':
    unittest.main()

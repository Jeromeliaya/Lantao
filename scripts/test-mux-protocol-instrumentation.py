#!/usr/bin/env python3
"""Read pinned git blobs, exercise both pure source transforms, never patch the supplied repos."""
import argparse
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('instrument_mux_protocol', HERE / 'instrument-mux-protocol.py')
patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patch)
REPO = Path.cwd()
CANDIDATE_REPO = REPO

def blobs(repo, parent):
    return {name: subprocess.run(['git', '-C', str(repo), 'show', f'{parent}:{name}'],
                                check=True, text=True, capture_output=True).stdout for name in patch.FILES}

class InstrumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {patch.BASELINE: blobs(REPO, patch.BASELINE), patch.CANDIDATE: blobs(CANDIDATE_REPO, patch.CANDIDATE)}

    def test_both_pinned_parents_transform_and_keep_await_budget(self):
        for parent, src in self.sources.items():
            with self.subTest(parent=parent):
                result = patch.transform(src, parent)
                self.assertEqual(set(result), set(patch.FILES))
                for name in src:
                    self.assertEqual(result[name].count('.await'), src[name].count('.await'), name)
                    self.assertEqual(result[name].count('.reserve('), src[name].count('.reserve('), name)
                    self.assertEqual(result[name].count('yield_now('), src[name].count('yield_now('), name)
                self.assertIn('RawIo::new(socket, diagnostic_conn)', result['src/transport.rs'])
                self.assertIn('RawIo::new(socket, diagnostic_conn)', result['src/server.rs'])
                self.assertIn('protocol_diagnostic::StreamObserver', result['src/mux.rs'])
                self.assertIn('local_peer', result['src/socks.rs'])
                self.assertIn('path_bind', result['src/client.rs'])

    def test_second_transform_fails_before_writes(self):
        for parent, src in self.sources.items():
            transformed = patch.transform(src, parent)
            with self.assertRaises(patch.PatchError):
                patch.transform(transformed, parent)

    def test_missing_and_duplicate_anchor_fail_closed(self):
        for parent, src in self.sources.items():
            for changed in [src['src/lib.rs'].replace('pub mod mux;', '// anchor removed'), src['src/lib.rs'] + '\npub mod mux;\n']:
                bad = dict(src); bad['src/lib.rs'] = changed
                with self.assertRaises(patch.PatchError): patch.transform(bad, parent)

    def test_unsupported_parent_and_dirty_source_rejected(self):
        with self.assertRaises(patch.PatchError): patch.transform(self.sources[patch.BASELINE], '0' * 40)
        with mock.patch.object(patch, 'git', side_effect=[patch.BASELINE, ' M src/core.rs']):
            with self.assertRaisesRegex(patch.PatchError, 'must be clean'):
                patch.apply(HERE.parent, patch.BASELINE, HERE / 'never-created-manifest.json')
        self.assertFalse((HERE / 'never-created-manifest.json').exists())

    def test_scheduler_branches_and_credit_constants_preserved(self):
        for parent, src in self.sources.items():
            result = patch.transform(src, parent)
            mux_before, mux_after = src['src/mux.rs'], result['src/mux.rs']
            for statement in ['slot.credit.fetch_sub(n, Ordering::AcqRel);', 'let cur = slot.credit.load(Ordering::Acquire);',
                              'let mut buf = vec![0u8; wire::CHUNK];', 'rd.read(&mut buf[..avail.min(wire::CHUNK)])',
                              'out_tx.send(frame)', 'ctrl_rx.try_recv()', 'out_rx.recv()']:
                self.assertEqual(mux_after.count(statement), mux_before.count(statement), statement)
            for line in mux_before.splitlines():
                if line.startswith('const '): self.assertIn(line, mux_after)
            if parent == patch.CANDIDATE:
                self.assertEqual(mux_after.count('fair.fill(&mut out_rx);'), 2)
                self.assertIn('deferred = Some(next);', mux_after)
                self.assertIn('self.ready.push_back', mux_after)
            self.assertIn('ProcessGuard::new("client")', result['src/bin/lantao-client.rs'])
            self.assertIn('ProcessGuard::new("server")', result['src/bin/lantao-server.rs'])

    def test_collector_outlives_runtime_and_original_async_body_is_exact(self):
        anchor = '#[tokio::main]\nasync fn main() -> Result<()> {\n'
        async_anchor = 'async fn protocol_async_main() -> Result<()> {\n'
        for parent, src in self.sources.items():
            transformed = patch.transform(src, parent)
            for role in ('client', 'server'):
                name = f'src/bin/lantao-{role}.rs'
                original = src[name]
                result = transformed[name]
                wrapper = result[result.index('fn main() -> Result<()> {'):result.index(async_anchor)]
                self.assertNotIn('#[tokio::main]', result)
                self.assertLess(wrapper.index('let _protocol_trace'), wrapper.index('let runtime'))
                self.assertIn('tokio::runtime::Builder::new_multi_thread()', wrapper)
                self.assertIn('.enable_all()', wrapper)
                self.assertIn('.expect("Failed building the Runtime")', wrapper)
                self.assertIn('runtime.block_on(protocol_async_main())\n}', wrapper)
                self.assertNotIn('.await', wrapper)
                self.assertEqual(result.split(async_anchor, 1)[1], original.split(anchor, 1)[1])

    def test_common_module_caps_privacy_and_no_extra_dependencies(self):
        module = (HERE / 'mux-protocol-diagnostic.rs').read_text()
        self.assertIn('EVENT_CAPACITY: usize = 131_072', module)
        self.assertIn('CONNECTION_CAPACITY: usize = 4096', module)
        self.assertIn('create_new(true)', module)
        self.assertIn('std::env::args().nth(1).as_deref() != Some("run")', module)
        self.assertIn('overflow_events', module)
        self.assertIn('parser_errors', module)
        self.assertNotIn('Cargo.toml', patch.FILES)
        self.assertNotIn('Cargo.lock', patch.FILES)
        self.assertNotIn('tokio::spawn', module)
        self.assertNotIn('yield_now', module)
        self.assertNotIn('reserve(', module)
        for field in ['auth_tag:', 'resume_key:', 'session:', 'target:', 'payload:']:
            self.assertNotIn(field, module[:module.index('#[cfg(test)]')])

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=REPO)
    parser.add_argument('--candidate-repo', type=Path)
    args, rest = parser.parse_known_args()
    REPO = args.repo.resolve()
    CANDIDATE_REPO = (args.candidate_repo or REPO).resolve()
    unittest.main(argv=[sys.argv[0], *rest])

#!/usr/bin/env python3
"""Build two explicitly derived diagnostic binaries, serially; retain provenance."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

assert __debug__, 'Evidence assertions must remain enabled'
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--harness', type=Path, required=True)
p.add_argument('--baseline', type=Path, required=True)
p.add_argument('--candidate', type=Path, required=True)
p.add_argument('--target', required=True)
p.add_argument('--target-dir', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
harness, output = a.harness.resolve(), a.output.resolve()
parents = {'baseline': 'dcb360757c3d32cc835a443dbf567620430c1d1e',
           'candidate': 'a83c0173ba307f6fa1a098be1c3ec268635b3564'}
assert a.target in ('x86_64-unknown-linux-musl', 'aarch64-unknown-linux-gnu')
assert not output.exists(), 'Never merge/overwrite a prior diagnostic build'
assert a.baseline.resolve() != a.candidate.resolve()
assert not os.environ.get('LANTAO_PROTOCOL_TRACE_DIR'), 'Trace collection is runtime-only'


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, text=True).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


for label in parents:
    root = getattr(a, label).resolve()
    assert git(root, 'rev-parse', 'HEAD') == parents[label]
    assert git(root, 'status', '--porcelain') == '', f'{label} source must start clean'
if os.environ.get('GITHUB_SHA'):
    assert git(harness, 'rev-parse', 'HEAD') == os.environ['GITHUB_SHA'], 'Harness exact event identity mismatch'
output.mkdir(parents=True)
provenance = output / 'derivation'
provenance.mkdir()
module = harness / 'scripts/mux-protocol-diagnostic.rs'
module_sha = sha(module)
shutil.copyfile(module, provenance / module.name)
record = {'protocol': 'mux-protocol-v1', 'instrumented_derivative': True,
          'frozen_formal_binary_identity': False,
          'harness_commit': git(harness, 'rev-parse', 'HEAD'),
          'run_id': os.environ.get('GITHUB_RUN_ID'), 'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
          'target': a.target, 'module_sha256': module_sha,
          'rustc': subprocess.check_output(['rustc', '-Vv'], text=True),
          'sources': {}, 'tools_sha256': {}}
tools = provenance / 'tools'
tools.mkdir()
for name in ('mux-protocol-diagnostic.rs', 'instrument-mux-protocol.py', 'build-mux-protocol.py',
             'diagnostic-mux-protocol.sh', 'check-mux-protocol-trace.py', 'check-protocol-local-tcp.py',
             'protocol-capture-source33.py', 'protocol-capture-derivation.json', 'protocol-trace-links.py',
             'test-mux-protocol-instrumentation.py', 'test-mux-protocol-checker.py',
             'test-mux-protocol-links.py', 'benchmark-runtime.py', 'smoke-runtime.py'):
    record['tools_sha256'][name] = sha(harness / 'scripts' / name)
    shutil.copyfile(harness / 'scripts' / name, tools / name)
try:
    for label, parent in parents.items():
        root = getattr(a, label).resolve()
        manifest = provenance / f'{label}-source.json'
        lock_before = sha(root / 'Cargo.lock')
        subprocess.run([sys.executable, str(harness / 'scripts/instrument-mux-protocol.py'),
                        '--source', str(root), '--parent', parent, '--manifest', str(manifest)], check=True)
        assert git(root, 'rev-parse', 'HEAD') == parent
        assert sha(root / 'Cargo.lock') == lock_before, 'No dependency/lock changes allowed'
        paths = sorted(set(git(root, 'diff', '--name-only').splitlines()) |
                       set(git(root, 'ls-files', '--others', '--exclude-standard').splitlines()))
        assert paths and all(name.startswith('src/') and name.endswith('.rs') for name in paths)
        diffs = []
        changed = {}
        for name in paths:
            old = subprocess.run(['git', 'show', f'HEAD:{name}'], cwd=root, text=True, capture_output=True)
            assert old.returncode in (0, 128)
            before = old.stdout if old.returncode == 0 else ''
            after = (root / name).read_text()
            changed[name] = {'before_sha256': hashlib.sha256(before.encode()).hexdigest() if old.returncode == 0 else None,
                             'after_sha256': sha(root / name)}
            diffs.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                           fromfile=f'{parent}/{name}', tofile=f'{label}-derived/{name}'))
        assert json.loads(manifest.read_text())['files'] == changed, 'Patcher/file inventory mismatch'
        diff_path = provenance / f'{label}-source.diff'
        with diff_path.open('x') as out:
            out.write(''.join(diffs))
        with (provenance / f'{label}-changed-files.json').open('x') as out:
            json.dump(changed, out, indent=2)
        for command, suffix in ((['cargo', 'test', '--locked', '--target', a.target, '--lib', 'protocol_diagnostic::tests'], 'unit'),
                                (['cargo', 'build', '--release', '--locked', '--target', a.target, '--bins'], 'build')):
            with (provenance / f'{label}-{suffix}.log').open('x') as log:
                env = dict(os.environ, CARGO_TARGET_DIR=str(a.target_dir.resolve()))
                subprocess.run(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            if suffix == 'unit':
                import re
                text = (provenance / f'{label}-{suffix}.log').read_text()
                matched = re.search(r'test result: ok\. (\d+) passed; 0 failed;', text)
                assert matched and int(matched[1]) >= 3, 'New diagnostic tests must actually execute'
        assert sha(root / 'Cargo.lock') == lock_before
        assert all(sha(root / name)==info['after_sha256'] for name,info in changed.items())
        bins = output / 'derived' / label
        bins.mkdir(parents=True)
        binaries = {}
        for name in ('lantao-server', 'lantao-client'):
            source = a.target_dir.resolve() / a.target / 'release' / name
            shutil.copy2(source, bins / name)
            binaries[name] = sha(bins / name)
        record['sources'][label] = {'parent': parent, 'instrumented_derivative': True,
                                   'lock_sha256': lock_before, 'binary_sha256': binaries,
                                   'source_diff_sha256': sha(diff_path),
                                   'patcher_manifest_sha256': sha(manifest),
                                   'changed_files': changed}
        print(json.dumps({'build': label, **record['sources'][label]}), flush=True)
    record['status'] = 'built'
except BaseException as error:
    record.update(status='failed', error_type=type(error).__name__, error=str(error))
    with (output / 'protocol-identities-failed.json').open('x') as out:
        json.dump(record, out, indent=2)
    raise
with (output / 'protocol-identities.json').open('x') as out:
    json.dump(record, out, indent=2)
    out.write('\n')
print('Two diagnostic derivatives built serially; no formal identity or admission claimed', flush=True)

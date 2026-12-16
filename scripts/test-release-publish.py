#!/usr/bin/env python3
"""Run publication against a fake gh; never contact GitHub or create a Release."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("publish-release.sh").resolve()

class PublishTests(unittest.TestCase):
    def invoke(self, tag, exists=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            for name in ("lantao-proxy-linux-aarch64.tar.gz", "lantao-proxy-windows-x86_64.zip", "SHA256SUMS"):
                (root / "dist" / name).touch()
            (root / "docs/releases").mkdir(parents=True)
            (root / "docs/releases" / (tag + ".md")).write_text("release notes")
            gh = root / "gh"
            gh.write_text("#!/usr/bin/env python3\nimport json,os,sys\nfrom pathlib import Path\nif sys.argv[1:3] == ['release','view']: sys.exit(0 if os.environ['EXISTS']=='1' else 1)\nassert sys.argv[1:3] == ['release','create']\nPath('called.json').write_text(json.dumps(sys.argv[3:]))\n")
            gh.chmod(0o755)
            env = dict(os.environ, PATH=str(root)+os.pathsep+os.environ["PATH"], TAG=tag, GITHUB_REPOSITORY="fixture/example", EXISTS=str(int(exists)))
            run = subprocess.run(["bash", str(SCRIPT)], cwd=root, env=env, capture_output=True, text=True)
            called = root / "called.json"
            return run, json.loads(called.read_text()) if called.exists() else None

    def test_prerelease_is_explicit_and_not_latest(self):
        for tag in ("v0.0.5-rc.1", "v0.0.5-beta.2+build-9"):
            with self.subTest(tag=tag):
                run,args = self.invoke(tag)
                self.assertEqual(run.returncode,0,run.stderr)
                self.assertIn("--prerelease",args)
                self.assertIn("--latest=false",args)
                self.assertIn("--verify-tag",args)
                self.assertEqual(args[0],tag)
                self.assertEqual(args[args.index("--notes-file")+1],"docs/releases/"+tag+".md")
                self.assertIn("dist/SHA256SUMS",args)

    def test_stable_and_build_metadata_keep_stable_behavior(self):
        for tag in ("v0.0.5", "v0.0.5+build-with-hyphens"):
            with self.subTest(tag=tag):
                run,args=self.invoke(tag)
                self.assertEqual(run.returncode,0,run.stderr)
                self.assertNotIn("--prerelease",args)
                self.assertNotIn("--latest=false",args)

    def test_existing_release_never_recreated(self):
        run,args=self.invoke("v0.0.5-rc.1",exists=True)
        self.assertNotEqual(run.returncode,0)
        self.assertIn("refusing to overwrite",run.stderr)
        self.assertIsNone(args)

    def test_invalid_tag_never_creates_release(self):
        run,args=self.invoke("v0.0.5-invalid tag")
        self.assertNotEqual(run.returncode,0)
        self.assertIsNone(args)

if __name__ == "__main__":
    unittest.main()

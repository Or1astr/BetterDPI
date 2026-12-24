"""Packaging source checks only: never invokes a builder or lifecycle hook."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('preparation', ROOT/'packaging/check_preparation.py')
preparation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preparation)


class PreparationTest(unittest.TestCase):
    def package_fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name in (ROOT/'packaging/source-files.txt').read_text().splitlines():
            target = root/name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/name, target)
        return root

    def test_native_boundaries(self):
        for src, header, message in (
                ('native/collector.cpp','anti.hpp','Accounting must stay independent'),
                ('native/history.cpp','db.hpp','Protection cannot depend on SQLite')):
            with self.subTest(src=src):
                root = self.package_fixture()
                path = root/src
                path.write_text('#include "'+header+'"\n'+path.read_text())
                with self.assertRaisesRegex(AssertionError, message):
                    preparation.check(root)

    def test_current_sources_and_recipe_agree(self):
        result = preparation.check(self.package_fixture())
        self.assertEqual(result['source_checks'], 'passed')
        self.assertEqual(result['runtime_files'], 23)

    def test_missing_query_module_is_detected_even_if_both_lists_omit_it(self):
        root = self.package_fixture()
        path = root/'packaging/source-files.txt'
        sources = path.read_text().splitlines()
        sources.remove('native/query.cpp')
        path.write_text('\n'.join(sources)+'\n')
        with self.assertRaisesRegex(AssertionError, 'Native source missing from SDK input list'):
            preparation.check(root)
        (root/'native/query.cpp').unlink()
        with self.assertRaisesRegex(AssertionError, 'Missing native module query'):
            preparation.check(root)

    def test_native_runtime_inventory_has_no_interpreter_or_private_state(self):
        manifest=json.loads((ROOT/'packaging/runtime-manifest.json').read_text())
        self.assertIn('@betterdpid',manifest)
        for src,(path,_) in manifest.items():
            self.assertFalse(src.endswith(('.py','.pyc')))
            self.assertFalse(path.startswith(('/tmp/','/var/run/','/etc/config/')))
        self.assertEqual(manifest['@betterdpid'],['/usr/sbin/betterdpid','0755'])

    def test_prepare_copies_shared_queue_header(self):
        root = self.package_fixture()
        path = root/'Makefile'
        path.write_text(path.read_text().replace('./egress_queue.h ', ''))
        with self.assertRaisesRegex(AssertionError, 'Missing Build/Prepare input'):
            preparation.check(root)

    def test_sdk_rejects_unlisted_development_files(self):
        root = self.package_fixture()
        (root/'diagnostics.json').write_text('{}')
        with (root/'packaging/source-files.txt').open('a') as stream:
            stream.write('diagnostics.json\n')
        with self.assertRaisesRegex(AssertionError, 'Unexpected file'):
            preparation.check(root)

    def test_native_hook_must_not_start_an_interpreter(self):
        root = self.package_fixture()
        (root/'packaging/native/rpc-stats').write_text('#!/bin/sh\nexec python3\n')
        with self.assertRaisesRegex(AssertionError, 'Wrong native hook'):
            preparation.check(root)


if __name__ == '__main__':
    unittest.main()

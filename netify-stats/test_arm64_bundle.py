"""Package-selection checks with synthetic payloads and fake package managers."""
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from test_update_manifest import builder


class Downloads(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.version = '0.6.0'
        for series, (sdk, fmt) in builder.TARGETS.items():
            for arch in builder.ARCHITECTURES:
                data = (series + arch).encode()
                (self.root / f'BetterDPI-{self.version}-openwrt-{sdk}-{arch}.{fmt}').write_bytes(data)
                if arch == 'x86_64':
                    (self.root / f'BetterDPI-openwrt-{series}-{arch}.{fmt}').write_bytes(data)
        self.doc = builder.build_manifest(self.root, self.version, 'V'+self.version)
        if sys.platform=='darwin':
            sha = self.root/'sha256sum'
            sha.write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
            sha.chmod(0o755)
        for manager in ['apk','opkg']:
            cmd = self.root/manager
            cmd.write_text('#!/bin/sh\necho "$@" >>"$LOG"\n')
            cmd.chmod(0o755)

    def test_install(self):
        for series, variants in self.doc['packages'].items():
            path = builder.arm_bundle(self.root,series,variants,write=True)
            with tarfile.open(path) as archive:
                for m in archive:
                    (self.root/m.name).write_bytes(archive.extractfile(m).read())
            script = self.root/'install.sh'
            script.write_text(script.read_text().replace('/etc/openwrt_release','./firmware'))
            calls = self.root/'calls'
            def install(arch, release, ok):
                calls.write_text('')
                (self.root/'firmware').write_text(f'DISTRIB_ID=OpenWrt\nDISTRIB_RELEASE={release}.9\nDISTRIB_ARCH={arch}\n')
                result = subprocess.run(['sh',str(script)],cwd=self.root, capture_output=True,
                    env=dict(PATH=str(self.root)+':'+os.defpath,LOG=str(calls)))
                self.assertEqual(result.returncode==0,ok,result.stderr)
                if ok:
                    pkg = variants[arch]['filename']
                    expected = 'update\ninstall ./' if series=='24.10' else 'update\nadd --allow-untrusted ./'
                    self.assertEqual(calls.read_text(),expected+pkg+'\n')
                else:
                    self.assertEqual(calls.read_text(), '')
            for arch in builder.ARM_ABIS:
                install(arch,series,True)
                install(arch,'23.05',False)
            for arch in ['x86_64','arm_cortex-a7','aarch64_unknown']:
                install(arch,series,False)
            (self.root/variants[builder.ARM_ABIS[0]]['filename']).write_bytes(b'wrong')
            install(builder.ARM_ABIS[0],series,False)

    def test_four_downloads_and_old_client_lookup(self):
        subprocess.run([sys.executable,builder.__file__,'--version',self.version,'--tag','V'+self.version,
                        '--release-dir',str(self.root)],check=True)
        self.assertEqual(len(list(self.root.glob('BetterDPI-openwrt-*'))),4)
        for series, variants in self.doc['packages'].items():
            self.assertEqual(set(variants),set(builder.ARCHITECTURES))
            builder.arm_bundle(self.root,series,variants)
            compat = self.root/variants[builder.ARM_ABIS[1]]['filename']
            data = compat.read_bytes()
            compat.unlink()
            with self.assertRaises(ValueError):
                builder.build_manifest(self.root,self.version,'V'+self.version)
            compat.write_bytes(data)

#!/usr/bin/env python3
"""Native host build, compatibility tests and opt-in reproducible benchmarks.

Only compilation inputs are downloaded. All tests below use synthetic streams,
local fixtures and fake service/package controls. No calls to a router.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / 'native'
DEPS = NATIVE / '.deps'
TESTS = NATIVE / 'tests'
DOWNLOADS = {
    'nlohmann/json.hpp': (
        'https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp',
        '9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6'),
    'blake2.tar.gz': (
        'https://codeload.github.com/BLAKE2/BLAKE2/tar.gz/refs/tags/20190724',
        '7f2c72859d462d604ab3c9b568c03e97b50a4052092205ad18733d254070ddc2'),
}

def write_if_changed(path, data):
    if not path.exists() or path.read_bytes() != data:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as h:
            h.write(data)
        os.replace(h.name, path)

def prepare():
    for filename, (url, digest) in DOWNLOADS.items():
        target = DEPS / filename
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == digest:
            continue
        with urllib.request.urlopen(url, timeout=50) as response:
            data = response.read(2*1024*1024)
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit('Dependency checksum mismatch for '+filename)
        write_if_changed(target, data)
    with tarfile.open(DEPS/'blake2.tar.gz') as source:
        for name in ('blake2.h','blake2-impl.h','blake2b-ref.c'):
            content = source.extractfile('BLAKE2-20190724/ref/'+name).read()
            write_if_changed(DEPS/'blake'/name, content)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dependencies-only',action='store_true')
    parser.add_argument('--benchmark',action='store_true')
    parser.add_argument('--build-dir',type=Path,default=NATIVE/'.build/host')
    parser.add_argument('-j','--jobs',type=int,default=2)
    args = parser.parse_args()
    prepare()
    if args.dependencies_only:
        return
    build = args.build_dir.resolve()
    def run(*cmd):
        subprocess.run(cmd, cwd=ROOT, check=True)
    cc = os.environ.get('CC', 'cc')
    cxx = os.environ.get('CXX', 'c++')
    ldflags = shlex.split(os.environ.get('LDFLAGS',''))
    if sys.platform == 'darwin' and not ldflags:
        for prefix in ('/opt/homebrew','/usr/local'):
            if Path(prefix+'/opt/openssl@3/lib').is_dir():
                ldflags.append('-L'+prefix+'/opt/openssl@3/lib')
                break
    cxxflags = shlex.split(os.environ.get('CXXFLAGS','-Os'))
    run('make','-s','-f','native/build.mk','-j'+str(args.jobs),'CC='+cc,'CXX='+cxx,
        'CFLAGS='+os.environ.get('CFLAGS','-Os'), 'BUILD='+str(build),
        'CXXFLAGS='+' '.join(cxxflags), 'LDFLAGS='+' '.join(ldflags))
    full = [s.stem for s in NATIVE.glob('*.cpp') if s.stem != 'main']+['egress_queue','egress_budget']
    def test(name, units, script=None, bench=None):
        target = build/name
        command = shlex.split(cxx) + ['-std=c++17','-Inative','-Inative/.deps','-Wall','-Wextra',
            *cxxflags,str(TESTS/(name+'.cpp')),*(str(build/(unit+'.o')) for unit in [*units,'common','blake']),
            *ldflags,'-lsqlite3','-lz','-lcrypto','-lpthread','-ldl','-o',str(target)]
        run(*command)
        if script:
            run(sys.executable,'-B',str(TESTS/(script+'.py')),str(target))
        else:
            run(str(target))
        if bench and args.benchmark:
            run(sys.executable,'-B',str(TESTS/(bench+'.py')),str(target))
    test('system',[s for s in full if s!='common'])
    test('collector_stream',['stream'],'collector_stream')
    test('collector',['collector','minute','accounting','storage','proxy','wan','classify','stream'],
         'collector_diff','collector_benchmark')
    test('report_probe',['report','classify','query'],'report_diff','report_benchmark')
    test('update_probe',['update'],'update_diff')
    policy = ['anti','fast','history','detection','wave']
    test('anti_driver',policy,'anti_diff','anti_bench')
    test('packet_policy',policy+['conntrack'],'packet_policy')
    test('executor_check',policy+['conntrack'])
    print('Native compliance suite passed')

if __name__=='__main__':
    main()

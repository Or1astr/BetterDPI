"""Exercise the C++ updater in a private test root with no network or real installs."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

PROBE = Path(sys.argv[1]).resolve(strict=True)
ARCH = 'x86_64' if platform.machine() in ('x86_64','amd64') else 'aarch64_cortex-a53'
VERSION = '0.7.3'
CONTENT = b'local installation fixture'

MOCK = r"""
import json,os,sys,time
from pathlib import Path
root=Path(sys.argv[0]).parents[2]
assert (root/'test-only').is_file()
args=sys.argv[1:]
def setting(key,default=''):
 f=root/key
 return f.read_text().strip() if f.is_file() else default
def wait(key):
 end=time.monotonic()+5
 while (root/key).exists() and time.monotonic()<end:time.sleep(.015)
if sys.argv[0].endswith('curl'):
 assert args[0]=='-q' and '--location' not in args
 assert args[args.index('--proto')+1]=='=https' and '--globoff' in args
 assert '--insecure' not in args and '-k' not in args
 assert args[args.index('--header')+1]=='Accept-Encoding: identity'
 assert args[args.index('--config')+1]=='-'
 assert not any('https:' in arg for arg in args)
 url=json.loads(sys.stdin.read().partition('=')[2].strip())
 assert url.startswith(('https://github.com/Or1astr/BetterDPI/releases/', 'https://release-assets.githubusercontent.com/'))
 kind='manifest' if args[args.index('--output')+1].endswith('/manifest.json') else 'package'
 assert int(args[args.index('--max-time')+1]) in range(1, 21 if kind=='manifest' else 121)
 path=Path(args[args.index('--output')+1])
 assert 'netify-stats-update' in str(path) and not path.exists()
 assert int(args[args.index('--max-filesize')+1])== (65536 if kind=='manifest' else len(CONTENT))
 wait('pause_network')
 if setting('network')=='error':
  sys.stderr.write('https://private.example/not-for-logs')
  sys.exit(7)
 status=setting('http','200')
 destination=''
 if setting('redirect') and url.startswith('https://github.com/'):
  status='302'
  destination=setting('redirect')
 body=(root/kind).read_bytes() if status=='200' else b''
 path.write_bytes(body)
 print("HTTP/1.1 "+status+"\r\nContent-Length: "+setting('length',str(len(body)))+"\r\nContent-Encoding: "+setting('encoding','identity')+"\r\n\r\n\n"+status+"\n"+destination,end='')
else:
 apk=sys.argv[0].endswith('apk')
 if args[0] in ('status','list'):
  assert args==(['list','--manifest','luci-app-netify-stats'] if apk else ['status','luci-app-netify-stats'])
  v=setting('installed','0.6.0-r1')
  if apk:print('luci-app-netify-stats '+v)
  else:print('Package: luci-app-netify-stats\nVersion: '+v+'\nStatus: install user installed')
 else:
  assert args[:-1]==(['add','--no-network','--allow-untrusted'] if apk else ['install'])
  assert Path(args[-1]).read_bytes()==CONTENT
  state=json.loads((root/'var/run/netify-stats-update/status.json').read_bytes())
  assert state['installer_pid']==os.getpid() and state['installer_start'] and state['state']=='installing'
  if Path('/proc/self/fd').exists():
   for fd in Path('/proc/self/fd').iterdir():
    try:link=os.readlink(fd)
    except OSError:continue
    assert 'job.lock' not in link and 'netify-stats-control.lock' not in link
    if fd.name in ('0','1','2'):assert link=='/dev/null'
  with (root/'calls').open('a') as f: print(' '.join(args),file=f)
  wait('pause_install')
  if setting('install_status')=='fail':sys.exit(2)
  if not setting('install_status'):(root/'installed').write_text(state['candidate']['version']+'-r1')
"""

def manifest(series,package_arch=ARCH,version=VERSION,legacy=False):
    fmt = 'apk' if series=='25.12' else 'ipk'
    name = f'BetterDPI-{version}-openwrt-{series}.5-{"all" if legacy else package_arch}.{fmt}'
    candidate = dict(filename=name,size=len(CONTENT),format=fmt,
                     sha256=hashlib.sha256(CONTENT).hexdigest())
    return dict(schema=1 if legacy else 2,version=version,tag='V'+version,
                packages={series:candidate if legacy else {package_arch:candidate}})


class Fixture:
    def __init__(self, root, series):
        self.root=root
        self.series=series
        self.status=root/'var/run/netify-stats-update/status.json'
        self.binary=root/'usr/sbin/betterdpid'
        for folder in ('etc','etc/apk','var/run','usr/bin','usr/sbin'):
            (root/folder).mkdir(parents=True,exist_ok=True)
        (root/'test-only').touch()
        shutil.copy2(PROBE,self.binary)
        self.release()
        for name in ('curl','apk' if series=='25.12' else 'opkg'):
            binary=root/'usr/bin'/name
            binary.write_text(f'#!{sys.executable}\nCONTENT={CONTENT!r}\n'+MOCK)
            binary.chmod(0o700)
        self.prepare()
        (root/'package').write_bytes(CONTENT)

    def release(self, arch=ARCH, release=None):
        release = release if release is not None else self.series+'.5'
        (self.root/'etc/openwrt_release').write_text(
            f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{release}'\nDISTRIB_ARCH='{arch}'\n")

    def prepare(self, m=None):
        (self.root/'manifest').write_text(json.dumps(m or manifest(self.series)))

    def run(self,*args):
        return json.loads(subprocess.check_output([self.binary,*args],timeout=6))

    def state(self):
        return json.loads(self.status.read_text())

    def poll(self, *, final=True):
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            out=self.run('status')
            if bool(out['busy']) != final:
                return out
            time.sleep(.025)
        raise AssertionError(('timeout', self.state(),out))

    def execute(self,*args):
        response=self.run(*args)
        if not response['busy']:
            return response
        assert response.get('error','')=='',response
        result=self.poll()
        assert 'worker_pid' not in result and 'job_id' not in result and 'manager' not in result
        return result

    def offer(self):
        self.prepare()
        offer=self.execute('check')
        assert offer['state']=='available' and offer['candidate']['arch']==ARCH,offer
        assert self.status.stat().st_mode & 0o777==0o600
        assert self.status.parent.stat().st_mode & 0o777==0o700
        return offer

    def basic(self):
        assert self.run('status')['state']=='idle' and not self.status.parent.exists()
        self.release('arm_cortex-a7')
        assert self.run('check')['error']=='unsupported_platform'
        self.release(release='SNAPSHOT')
        assert self.run('check')['error']=='unsupported_platform'
        self.release()
        if self.series=='25.12':
            self.release('')
            (self.root/'etc/apk/arch').write_text(ARCH+'\n')
            self.offer()
            self.release()
        self.prepare(manifest(self.series,legacy=True,version='0.5.6'))
        assert self.execute('check')['state']=='up_to_date'
        self.prepare(manifest(self.series,legacy=True))
        legacy=self.execute('check')
        assert legacy['state']=='unsupported' and legacy['error']=='unsupported_platform',legacy
        assert self.run('install',VERSION)['error']=='update_not_checked'
        self.prepare(manifest(self.series,'arm_unsupported'))
        assert self.execute('check')['error']=='invalid_manifest'
        self.offer()
        assert self.run('install','0.7.4')['error']=='candidate_changed'
        self.offer()
        state=self.state()
        state.update(checked_at=1)
        self.status.write_text(json.dumps(state))
        assert self.run('install',VERSION)['error']=='check_expired'
        self.offer()
        state=self.state()
        state['candidate']['arch']='arm_unsupported'
        self.status.write_text(json.dumps(state))
        assert self.run('install',VERSION)['error']=='candidate_changed'
        self.offer()
        (self.root/'installed').write_text('0.7.4-r1')
        assert self.execute('install',VERSION)['state']=='up_to_date'
        assert not (self.root/'calls').exists()
        (self.root/'installed').unlink()
        self.offer()
        ok=self.execute('install',VERSION)
        assert ok['state']=='succeeded' and ok['installed_version']==VERSION+'-r1',ok
        assert self.execute('check')['state']=='up_to_date'
        assert not list(self.status.parent.glob('download-*'))

    def rejection(self):
        for change in (dict(size=True), dict(size=2**26), dict(size=0), dict(sha256='q'*64),
                       dict(filename='../wrong.apk'), dict(format='ipk')):
            bad=manifest(self.series)
            bad['packages'][self.series][ARCH].update(change)
            self.prepare(bad)
            assert self.execute('check')['error']=='invalid_manifest',change
        for key,value,code in (('http','404','manifest_unavailable'),('encoding','gzip','network_error'),
                               ('length','999999','download_too_large'),('network','error','network_error'),
                               ('redirect','https://github.com@another.example/f','network_error'),
                               ('redirect','https://github.com:8443/x','network_error'),
                               ('redirect','http://github.com/x','network_error')):
            self.prepare()
            p=self.root/key
            p.write_text(value)
            result=self.execute('check')
            assert result['error']==code and 'private.example' not in json.dumps(result),result
            p.unlink()
        self.offer()
        (self.root/'package').write_bytes(CONTENT[::-1])
        assert self.execute('install',VERSION)['error']=='checksum_mismatch'
        self.offer()
        (self.root/'package').write_bytes(CONTENT[1:])
        assert self.execute('install',VERSION)['error']=='size_mismatch'
        (self.root/'package').write_bytes(CONTENT)
        self.offer()
        with open(self.root/'var/run/netify-stats-control.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            assert self.execute('install',VERSION)['error']=='operation_busy'
        assert not (self.root/'calls').exists()
        for action,code in [('fail','install_failed'),('skip','install_verification_failed')]:
            self.offer()
            (self.root/'install_status').write_text(action)
            assert self.execute('install',VERSION)['error']==code
        (self.root/'install_status').unlink()
        (self.root/'redirect').write_text('https://release-assets.githubusercontent.com/v?value=demo')
        self.offer()
        with self.status.parent.joinpath('job.lock').open('a') as held:
            fcntl.flock(held,fcntl.LOCK_EX)
            assert self.run('check')['error']=='operation_busy'

    def locks(self):
        orphan=self.status.parent/'download-old'
        orphan.mkdir(parents=True)
        (orphan/'sample').touch()
        symlink=self.status.parent/'download-link'
        symlink.symlink_to(self.root, target_is_directory=True)
        (self.root/'pause_network').touch()
        assert self.run('check')['state']=='checking'
        assert self.run('check')['error']=='operation_busy'
        assert not orphan.exists() and symlink.is_symlink()
        (self.root/'pause_network').unlink()
        assert self.poll()['state']=='available'
        if sys.platform.startswith('linux'):
            pause=self.root/'pause_install'
            pause.touch()
            assert self.run('install',VERSION)['busy']
            deadline=time.monotonic()+6
            while not (self.root/'calls').exists():
                assert time.monotonic()<deadline
                time.sleep(.03)
            state=self.state()
            assert state['state']=='installing' and state['installer_start']
            os.kill(state['worker_pid'],signal.SIGTERM)
            assert self.run('status')['installation_active']
            assert self.run('check')['error']=='operation_busy'
            pause.unlink()
            assert self.poll()['state']=='interrupted'
        dead={'state':'installing','worker_pid':os.getpid(),'worker_start':'wrong-start-time'}
        self.status.write_text(json.dumps(dead))
        assert self.run('status')['state']=='interrupted'
        self.status.unlink()
        self.status.symlink_to(self.root/'manifest')
        assert self.run('status')['error']=='status_invalid'


if __name__=='__main__':
    for series in ('24.10','25.12'):
        with tempfile.TemporaryDirectory() as temp:
            Fixture(Path(temp).resolve(),series).basic()
        print(f'{series} architecture-bound check and installation lifecycle passed',flush=True)
    for method in ('rejection','locks'):
        with tempfile.TemporaryDirectory() as temp:
            getattr(Fixture(Path(temp).resolve(),'25.12'),method)()
        print(f'{method} cases passed',flush=True)

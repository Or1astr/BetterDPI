"""Exercise the shipped hooks under the two OpenWrt package startup orders.

All executable paths are rewritten to a temporary root. Only a small shell
model of rc.common and fake native, ubus and rpcd commands run on the host.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


SOURCE = Path(__file__).resolve().parent / 'packaging'
INLINE = 'betterdpi-inline'
MAIN = 'netify-stats'


# rc.common checks *both* start and stop links and only dispatches registered
# commands. A plain ". script; status" would hide two upgrade regressions.
RC = r'''#!/bin/sh
initscript=$0
action=$1
name=${0##*/}
rc="$LAB/etc/rc.d"
enable() {
    ln -sf "../init.d/$name" "$rc/S$START$name"
    ln -sf "../init.d/$name" "$rc/K$STOP$name"
}
disable() { rm -f "$rc"/[SK]??"$name"; }
enabled() { [ -L "$rc/S$START$name" ] && [ -L "$rc/K$STOP$name" ]; }
extra_command() { ALLOWED="$ALLOWED $1"; }
procd_open_instance() { :; }
procd_set_param() {
    if [ "$1" = command ]; then printf '%s %s\n' "$2" "$3" > "$LAB/daemon"; fi
}
procd_close_instance() { :; }
service_running() { [ -e "$LAB/daemon" ]; }
sleep() { echo wait >> "$LAB/waits"; }
ALLOWED="start stop enable disable enabled"
'''
DISPATCH = r'''
if [ "$USE_PROCD" = 1 ]; then
    start() { start_service; }
    stop() {
        [ "$STOP_FAIL" = 1 ] || rm -f "$LAB/daemon"
        # rc.common does not propagate the result of procd_kill.
        if command -v service_stopped >/dev/null; then service_stopped; fi
    }
fi
case " $ALLOWED $EXTRA_COMMANDS " in
    *" $action "*) "$action" ;;
    *) echo "help" ;;
esac
'''


class NativeLifecycleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='betterdpi-hooks-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ('etc/rc.d', 'etc/init.d', 'usr/sbin', 'tmp/netify-stats',
                     'tmp/betterdpi-anti-pcdn'):
            (self.root / name).mkdir(parents=True)
        self.history = ('etc/netify-stats.json', 'etc/betterdpi-anti-pcdn.json',
                        'etc/netifyd.conf', 'tmp/netify-stats/stats.db',
                        'tmp/betterdpi-anti-pcdn/distribution-history.json')
        for name in self.history:
            (self.root / name).write_bytes(b'preserve this')
        self.write('usr/sbin/betterdpid', r'''#!/bin/sh
case "$1" in
    prerequisites) exit "${READY:-0}" ;;
    inline-on) echo on >"$LAB/inline-mode" ;;
    inline-off) echo off >"$LAB/inline-mode" ;;
    inline-status) exit "${STATUS:-0}" ;;
    *) exit 2 ;;
esac
''')
        self.write('usr/sbin/ubus', '#!/bin/sh\necho "$*" >> "$LAB/ubus"\n')
        self.write('etc/init.d/rpcd', '#!/bin/sh\necho "$1" >> "$LAB/rpcd"\n')
        for service in (MAIN, INLINE):
            self.write('etc/init.d/' + service,
                       RC + self.rewrite('native/' + service + '.init') + DISPATCH)
        self.write('post-install', self.rewrite('native/post-install'))
        self.write('pre-deinstall', self.rewrite('pre-deinstall'))

    def tearDown(self):
        for name in self.history:
            self.assertEqual((self.root / name).read_bytes(), b'preserve this', name)

    def write(self, name, script):
        path = self.root / name
        path.write_text(script)
        path.chmod(0o755)

    def rewrite(self, name):
        script = (SOURCE / name).read_text()
        return re.sub(r'/(?:usr/sbin|etc/init\.d|etc/rc\.d|tmp|var/run)/',
                      lambda m: str(self.root) + m.group(), script)

    def call(self, service, action='', expected=0, **extra):
        path = self.root / ('etc/init.d' if action else '') / service
        result = subprocess.run([str(path), action], cwd=self.root, capture_output=True,
                                text=True, timeout=5, env=dict(LAB=str(self.root),
                                PATH=str(self.root / 'usr/sbin') + os.pathsep + os.defpath,
                                **extra))
        self.assertEqual(result.returncode, expected, (service, action, result.stderr))
        self.assertNotIn('help', result.stdout)

    def install(self, manager, upgrade, **env):
        if manager == 'apk':
            env['pkgname'] = 'luci-app-netify-stats'
        if upgrade or manager == 'opkg':
            env['PKG_UPGRADE'] = str(int(upgrade))
        # opkg sources postinst-pkg inside default_postinst before this
        # loop. apk appends it to the generated script after default_postinst.
        if manager == 'opkg':
            self.call('post-install', **env)
        for service in (INLINE, MAIN):
            if not upgrade:
                self.call(service, 'enable', **env)
            self.call(service, 'start', **env)
        if manager == 'apk':
            self.call('post-install', **env)

    def inline(self, expected):
        link = (self.root / 'etc/rc.d/S98betterdpi-inline').is_symlink()
        mode = self.root / 'inline-mode'
        self.assertEqual(link, expected)
        if mode.exists():
            self.assertEqual(mode.read_text().strip(), 'on' if expected else 'off')

    def test_enabled_056_addon_survives_both_upgrade_orders(self):
        for prefix in ('S98', 'K9'):
            (self.root / 'etc/rc.d' / (prefix + INLINE)).symlink_to('../init.d/' + INLINE)
        (self.root / 'usr/sbin/betterdpi-inline').touch()
        for manager in ('apk', 'opkg'):
            with self.subTest(manager=manager):
                self.install(manager, True)
                self.inline(True)
                self.assertEqual((self.root / 'daemon').read_text().strip(),
                                 str(self.root / 'usr/sbin/betterdpid') + ' daemon')
                self.assertIn('betterdpi-inline', (self.root / 'ubus').read_text())

    def test_an_upgrade_does_not_turn_an_explicit_stop_back_on(self):
        self.call(INLINE, 'enable')
        self.call(INLINE, 'stop')
        self.install('apk', True)
        self.assertEqual((self.root / 'inline-mode').read_text().strip(), 'off')
        self.call(INLINE, 'enabled')

    def test_no_implicit_inline_opt_in(self):
        for manager in ('apk', 'opkg'):
            for upgrade in (True, False):
                with self.subTest(manager=manager, upgrade=upgrade):
                    self.install(manager, upgrade)
                    self.inline(False)
                    self.assertTrue((self.root / 'daemon').exists())

    def test_disabled_or_incomplete_install_keeps_collector_off(self):
        for manager in ('apk', 'opkg'):
            for result in ('3', '4'):
                with self.subTest(manager=manager, result=result):
                    self.install(manager, False, READY=result)
                    self.assertFalse((self.root / 'daemon').exists())
                    self.assertFalse((self.root / 'etc/rc.d/S96netify-stats').is_symlink())

    def test_explicit_switch_and_status(self):
        for action in ('enable', 'start'):
            self.call(INLINE, action)
        self.inline(True)
        for action in ('running', 'status'):
            self.call(INLINE, action)
            self.call(INLINE, action, STATUS='1', expected=1)
        for action in ('stop', 'disable'):
            self.call(INLINE, action)
        self.inline(False)
        self.assertFalse((self.root / 'etc/rc.d/K9betterdpi-inline').is_symlink())

    def test_image_build_and_invalid_settings_leave_services_alone(self):
        for hook in ('post-install', 'pre-deinstall'):
            self.call(hook, IPKG_INSTROOT=str(self.root))
        self.call(INLINE, 'enable', IPKG_INSTROOT=str(self.root))
        self.inline(False)
        self.call('post-install', READY='1', expected=1)
        self.assertFalse((self.root / 'daemon').exists())
        self.assertFalse((self.root / 'rpcd').exists())

    def test_failed_stop_aborts_both_hooks(self):
        (self.root / 'daemon').write_text('still running')
        for hook in ('post-install', 'pre-deinstall'):
            self.call(hook, STOP_FAIL='1', expected=1)
        self.assertEqual((self.root / 'daemon').read_text(), 'still running')
        self.assertTrue((self.root / 'waits').exists())
        self.assertFalse((self.root / 'rpcd').exists())

    def test_uninstall_leaves_data_and_removes_autostart(self):
        self.install('apk', False)
        self.call('pre-deinstall')
        self.assertFalse((self.root / 'daemon').exists())
        self.assertFalse(list((self.root / 'etc/rc.d').iterdir()))


if __name__ == '__main__':
    unittest.main()

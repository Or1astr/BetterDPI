"""Read-only source/recipe consistency checks. Does not build or install a package."""
import argparse
import json
from pathlib import Path
import re
import shlex


ROOT = Path(__file__).resolve().parents[1]
CATALOG_SOURCES = {
    'netify-stats.zh-cn.lmo': 'po/zh_Hans/netify-stats.po',
    'netify-stats.zh-tw.lmo': 'po/zh_Hant/netify-stats.po',
}


def check(root=ROOT):
    manifest = json.loads((root/'packaging/runtime-manifest.json').read_text())
    recipe = (root/'Makefile').read_text()
    installed = {}
    for line in recipe.splitlines():
        match = re.match(r'\s*\$\(INSTALL_(BIN|DATA)\) (.+)$', line)
        if not match:
            continue
        tokens = shlex.split(match[2])
        target = tokens[-1].replace('$(1)', '')
        for source in tokens[:-1]:
            source = source.removeprefix('./').replace('$(PKG_BUILD_DIR)/out/', '@')
            destination = target + Path(source).name if target.endswith('/') else target
            assert source not in installed, 'Duplicate install: '+source
            installed[source] = [destination, '0755' if match[1] == 'BIN' else '0644']
    assert installed == manifest, 'Makefile installation differs from runtime-manifest.json'
    assert len({entry[0] for entry in manifest.values()}) == len(manifest), 'Duplicate destination'
    assert manifest.get('@betterdpid') == ['/usr/sbin/betterdpid', '0755'], 'Missing native daemon'
    assert not any(source.endswith(('.py','.pyc')) for source in manifest), 'Python runtime file in native package'
    assert '+python' not in recipe and 'PKGARCH:=all' not in recipe, 'Native packages must select a CPU architecture'
    for library in ('+libsqlite3', '+libstdcpp', '+libopenssl', '+zlib', '+netifyd', '+ip-full'):
        assert library in recipe, 'Missing dependency '+library
    assert '-f native/build.mk' in recipe
    for hook in ('rpc-stats','rpc-anti','netify-stats.init','betterdpi-inline.init','post-install'):
        content = (root/'packaging/native'/hook).read_text()
        assert '/usr/sbin/betterdpid' in content and 'python' not in content.lower(), 'Wrong native hook '+hook
    for module in ('collector', 'anti', 'packet', 'report', 'update', 'query', 'control', 'daemon', 'main'):
        assert (root/'native'/(module+'.cpp')).is_file(), 'Missing native module '+module
    sources = {f.relative_to(root).as_posix() for f in (root/'native').iterdir()
               if f.suffix in ('.cpp', '.hpp','.mk')} | {'egress_budget.c','egress_budget.h','egress_queue.c','egress_queue.h'}
    for filename in ('egress_budget.c','egress_budget.h','egress_queue.c','egress_queue.h'):
        assert './'+filename in recipe, 'Missing Build/Prepare input '+filename
    for name in sources:
        source = (root/name).read_text()
        for header in re.findall(r'^#include "([^"]+)"',source,re.M):
            assert ((root/name).parent/header).is_file(), name+' includes missing header '+header
        if Path(name).stem in ('collector','query','storage','accounting','report','minute','wan','classify','proxy'):
            assert not re.search(r'#include "(anti|fast|packet|executor|detection)\.hpp"',source), 'Accounting must stay independent'
        if Path(name).stem in ('anti','packet','executor','detection','history','fast','wave'):
            assert not re.search(r'#include "(db|storage|collector|report|query|wan)\.hpp"',source), 'Protection cannot depend on SQLite'
    for name, source in CATALOG_SOURCES.items():
        assert (root/source).is_file(), 'Missing translation source: '+source
        assert (root/'i18n'/name).stat().st_size > 0, 'Missing precompiled translation: '+name
        assert 'i18n/'+name in manifest, 'Compiled translation missing from runtime manifest: '+name
    public_sources = (root/'packaging/source-files.txt').read_text().splitlines()
    assert len(public_sources) == len(set(public_sources)), 'Duplicate public source'
    assert (set(manifest) - {'@betterdpid'}).issubset(public_sources), 'Runtime file missing from public source list'
    assert set(CATALOG_SOURCES.values()).issubset(public_sources), 'Translation source missing from public source list'
    assert sources.issubset(public_sources), 'Native source missing from SDK input list'
    expected = (set(manifest) - {'@betterdpid'}) | sources | set(CATALOG_SOURCES.values()) | {
        'Makefile','packaging/runtime-manifest.json','packaging/source-files.txt'}
    assert set(public_sources) == expected, 'Unexpected file in the SDK source list'
    for source in public_sources:
        path = root/source
        assert source and not Path(source).is_absolute() and '..' not in Path(source).parts
        assert path.is_file() and not path.is_symlink(), 'Missing or linked public source: '+source
        assert not source.startswith(('dist/','REVIEW','REPAIR','verify_','deploy_')), 'Private/test artifact in public source list'
        assert path.suffix not in ('.db','.apk','.key'), 'Private/binary artifact in public source list'
    version = re.search(r'constexpr char VERSION\[\] = "([0-9.]+)"', (root/'native/common.hpp').read_text())[1]
    package_version = re.search(r'^PKG_VERSION:=(.+)$', recipe, re.M)[1]
    assert version == package_version, 'Recipe/runtime version mismatch'
    assert re.search(r'^PKG_RELEASE:=[1-9][0-9]*$', recipe, re.M), 'Invalid package revision'
    assert re.search(r'^PKG_LICENSE:=GPL-3\.0-only$', recipe, re.M), 'Project license metadata mismatch'
    assert re.search(r'^PKG_LICENSE_FILES:=LICENSE$', recipe, re.M), 'Project license file metadata mismatch'
    assert manifest.get('LICENSE') == ['/usr/share/licenses/luci-app-netify-stats/LICENSE', '0644'], 'Project license installation mismatch'
    assert 'LICENSE' in public_sources, 'Project license missing from source list'
    settings = ['/etc/netify-stats.json', '/etc/betterdpi-anti-pcdn.json']
    assert (root/'packaging/netify-stats.keep').read_text().splitlines() == settings
    for destination,_mode in manifest.values():
        assert destination not in settings and not destination.startswith(('/tmp/','/etc/config/','/var/run/')), \
            'Must not replace user settings or runtime data'
    # SDK scripts call the installed hooks instead of maintaining a second copy.
    for section, filename in [('postinst','post-install'), ('prerm','pre-deinstall')]:
        body = re.search(r'define Package/luci-app-netify-stats/'+section+r'\n(.*?)\nendef', recipe, re.S)[1]
        expected = '#!/bin/sh\n[ -n "$IPKG_INSTROOT" ] && exit 0\nexec /usr/lib/netify-stats/package-'+filename
        assert body.replace('$$', '$').strip() == expected, 'Hook mismatch: '+section
    rules = json.loads((root/'rules/community-rules.json').read_text())
    assert rules.get('revision') and rules.get('source'), 'Missing rule provenance'
    # Locally authored exact match, backed by an observation rather than an
    # imported dataset. Upstream lists must still pin a commit and a license.
    observed = 'cu-cn-north00002.gala.convection.cn'
    assert rules['exact'].get(observed) == ['icloud']
    assert rules['rule_sources']['exact'].get(observed) == 'betterdpi-reviewed'
    assert sum(s['id'] == 'betterdpi-reviewed' for s in rules['sources']) == 1
    for source in rules.get('sources', []):
        if source['id'] == 'betterdpi-reviewed':
            assert source['repo'] == 'https://github.com/ProxymanApp/Proxyman/issues/594'
            assert source['revision'] == '2022-12-09' and source['rules'] == 1
            assert [(kind, host) for kind, table in rules['rule_sources'].items()
                    for host, owner in table.items() if owner == source['id']] == [('exact', observed)]
            continue
        assert source.get('repo') and re.fullmatch('[0-9a-f]{40}', source.get('revision',''))
        assert source.get('license') and 'rules/'+source['license_file'] in manifest, 'Missing source license in package'
    for name in ('acl.json','menu.json','anti-pcdn-acl.json','anti-pcdn-menu.json'):
        json.loads((root/name).read_text())
    return {'version':version, 'runtime_files':len(manifest), 'internal_modules':sum(src.endswith(('.cpp','.c')) for src in sources),
            'source_checks':'passed'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, metavar='DIRECTORY',
                        help='Also verify the architecture-specific update manifest and release checksums')
    args = parser.parse_args()
    result = check()
    if args.release:
        from build_update_manifest import build_manifest, file_digest, arm_bundle, TARGETS
        root = args.release
        expected = build_manifest(root, result['version'], 'V'+result['version'])
        if json.loads((root/'update.json').read_bytes()) != expected:
            raise SystemExit('Update manifest does not match the built packages')
        packages = []
        for series, variants in expected['packages'].items():
            packages.extend(root/item['filename'] for item in variants.values())
            packages.append(root/f'BetterDPI-openwrt-{series}-x86_64.{TARGETS[series][1]}')
            packages.append(arm_bundle(root,series,variants))
        entries = (root/'SHA256SUMS').read_text().splitlines()
        if set(root.glob('BetterDPI-*')) != set(packages) or sorted(entries) != sorted(
                file_digest(p)[1]+'  '+p.name for p in packages+[root/'update.json']):
            raise SystemExit('Release file set or checksums do not match')
        result['verified_packages'] = len(packages)
    print(json.dumps(result, ensure_ascii=False))

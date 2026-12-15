#!/usr/bin/env python3
"""Build a local Baiz capture APK using pinned Google SDK tools, no Gradle/NDK.

Downloads are cached under work/android-capture-build, never install to a device.
An existing Android SDK license acceptance is required (or --accept-sdk-license).
"""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'android-capture'
BRAND_ICON = ROOT / 'web/public/brand/baize-cinnabar-c-v1.png'
CACHE = ROOT / 'work/android-capture-build'
REPOSITORY = 'https://dl.google.com/android/repository/'
PACKAGES = {
    'platform': ('platform-35_r02.zip', '0bb560a90a7a2cbd0dd8348224d518b638fe7949', 64273788),
    'darwin': ('build-tools_r35_macosx.zip', '93ab8ce91230e067b5add4bfa79919c52b27f072', 76857898),
}

def run(*args, env=None):
    subprocess.run([str(arg) for arg in args], check=True, env=env)

def download_package(key):
    filename, digest, size = PACKAGES[key]
    target = CACHE / filename
    if not target.exists() or target.stat().st_size != size or hashlib.sha1(target.read_bytes()).hexdigest() != digest:
        temporary = target.with_suffix('.part')
        print('Downloading verified Google SDK package:', filename, flush=True)
        with urllib.request.urlopen(REPOSITORY + filename, timeout=60) as response, temporary.open('wb') as out:
            received = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                received += len(chunk)
                if received > size:
                    raise RuntimeError('SDK archive exceeds declared size')
                out.write(chunk)
        if temporary.stat().st_size != size or hashlib.sha1(temporary.read_bytes()).hexdigest() != digest:
            temporary.unlink(missing_ok=True)
            raise RuntimeError('Google SDK archive integrity mismatch')
        temporary.replace(target)
    dest = CACHE / key
    if not dest.exists():
        dest.mkdir()
        with zipfile.ZipFile(target) as archive:
            expanded = 0
            for entry in archive.infolist():
                path = Path(entry.filename)
                if path.is_absolute() or '..' in path.parts or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise RuntimeError('Unsafe SDK archive entry')
                expanded += entry.file_size
                if expanded > 1024 * 1024 * 1024:
                    raise RuntimeError('SDK expansion budget exceeded')
                archive.extract(entry, dest)
                extracted = dest / path
                if not entry.is_dir() and entry.external_attr >> 16 & 0o111:
                    extracted.chmod(0o755)
    return dest

def source_digest():
    digest = hashlib.sha256()
    for path in sorted(APP.rglob('*'), key=lambda item: tuple(item.relative_to(ROOT).parts)):
        if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
            digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0')
            digest.update(path.read_bytes())
    digest.update(BRAND_ICON.relative_to(ROOT).as_posix().encode() + b'\0')
    digest.update(BRAND_ICON.read_bytes())
    return digest.hexdigest()

def verify_bundle():
    manifest = json.loads((ROOT / 'internal/companion/bundle.json').read_text())
    apk = ROOT / 'internal/companion/baiz-device.apk'
    if manifest['sha256'] != hashlib.sha256(apk.read_bytes()).hexdigest() or manifest['source_sha256'] != source_digest():
        raise SystemExit('Device helper bundle is stale; rebuild with make android.')
    print('Unified device helper bundle verified:', manifest['sha256'])


def installed_toolchain(sdk, system):
    """Use only an explicitly installed API 35 / build-tools 35 toolchain."""
    android = sdk / 'platforms' / 'android-35' / 'android.jar'
    tools = sdk / 'build-tools' / '35.0.0'
    suffix = '.exe' if system == 'Windows' else ''
    required = [android, tools / ('aapt2' + suffix), tools / ('zipalign' + suffix),
                tools / 'lib/d8.jar', tools / 'lib/apksigner.jar']
    if all(path.is_file() for path in required):
        return android, tools
    return None


def sdk_root(system):
    configured = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT')
    if configured:
        return Path(configured)
    if system == 'Windows' and os.environ.get('LOCALAPPDATA'):
        return Path(os.environ['LOCALAPPDATA']) / 'Android' / 'Sdk'
    return Path.home() / 'Library/Android/sdk'


def java_executables(system):
    suffix = '.exe' if system == 'Windows' else ''
    java_home = os.environ.get('JAVA_HOME')
    if not java_home and system == 'Darwin':
        java_home = subprocess.check_output(['/usr/libexec/java_home'], text=True).strip()
    if java_home:
        binaries = [Path(java_home) / 'bin' / (name + suffix) for name in ('java', 'javac', 'keytool')]
    else:
        binaries = [shutil.which(name + suffix) for name in ('java', 'javac', 'keytool')]
    if not all(path and Path(path).is_file() for path in binaries):
        raise SystemExit('未找到完整 JDK（java、javac、keytool）；请安装 JDK 17+ 并设置 JAVA_HOME。')
    return tuple(Path(path) for path in binaries)

SIGNING_PASSWORD = 'BAIZ_ANDROID_SIGNING_PASSWORD'


def signing_environment(new_key):
    password = os.environ.get(SIGNING_PASSWORD)
    if not password:
        if not sys.stdin.isatty():
            raise SystemExit(f'请通过 {SIGNING_PASSWORD} 提供本地 APK 签名口令。')
        password = getpass.getpass(f'APK 签名口令（{SIGNING_PASSWORD}）：')
        if new_key and password != getpass.getpass('再次输入新口令：'):
            raise SystemExit('两次输入的口令不一致。')
    if not password or (new_key and len(password) < 6):
        raise SystemExit('签名口令不能为空；新建 PKCS12 签名库至少需要 6 个字符。')
    return {**os.environ, SIGNING_PASSWORD: password}


def sign_apk(java, keytool, apksigner, aligned, result, *, allow_create=True):
    key = CACHE / 'capture-signing.p12'
    new_key = not key.exists()
    if new_key and not allow_create:
        raise SystemExit('Build android-capture first to create the local signing key.')
    env = signing_environment(new_key)
    if new_key:
        CACHE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as directory:
            staged = Path(directory) / key.name
            run(keytool, '-genkeypair', '-keystore', staged, '-storetype', 'PKCS12',
                '-storepass:env', SIGNING_PASSWORD, '-keypass:env', SIGNING_PASSWORD,
                '-alias', 'capture', '-keyalg', 'RSA', '-keysize', '3072', '-validity', '3650',
                '-dname', 'CN=Baiz Local Capture', env=env)
            staged.chmod(0o600)
            try:
                os.link(staged, key)  # Publish the complete key without replacing an existing identity.
            except FileExistsError:
                pass
    result.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=result.parent) as directory:
        signed = Path(directory) / result.name
        run(java, '-jar', apksigner, 'sign', '--ks', key, '--ks-pass', f'env:{SIGNING_PASSWORD}',
            '--key-pass', f'env:{SIGNING_PASSWORD}', '--out', signed, aligned, env=env)
        run(java, '-jar', apksigner, 'verify', '--verbose', signed)
        signed.replace(result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true', help='Verify the bundled APK and source digest without an Android SDK')
    parser.add_argument('--accept-sdk-license', action='store_true', help='Accept https://developer.android.com/studio/terms for build tools')
    args = parser.parse_args()
    if args.check:
        verify_bundle()
        return
    system = platform.system()
    if system not in ('Darwin', 'Windows'):
        raise SystemExit('设备助手构建支持 macOS 与 Windows。')
    sdk = sdk_root(system)
    license_file = sdk / 'licenses/android-sdk-license'
    if not args.accept_sdk_license and not (license_file.is_file() and license_file.stat().st_size):
        raise SystemExit('Android SDK license not accepted; use the SDK installer first or explicitly pass --accept-sdk-license.')
    CACHE.mkdir(parents=True, exist_ok=True)
    installed = installed_toolchain(sdk, system)
    if installed:
        android, tools = installed
    elif system == 'Darwin':
        platform_dir, tools_dir = download_package('platform'), download_package('darwin')
        android = next(platform_dir.rglob('android.jar'))
        tools = next(tools_dir.rglob('aapt2')).parent
    else:
        raise SystemExit('Android SDK 缺少 platforms;android-35 或 build-tools;35.0.0；请先通过 SDK Manager 安装。')
    suffix = '.exe' if system == 'Windows' else ''
    aapt = tools / ('aapt2' + suffix)
    java, javac, keytool = java_executables(system)
    out = CACHE / 'output'
    if out.exists():
        shutil.rmtree(out)
    classes, dex = out / 'classes', out / 'dex'
    classes.mkdir(parents=True)
    dex.mkdir()
    sources = sorted(APP.rglob('*.java'))
    run(javac, '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-classpath', android, '-d', classes, *sources)
    class_jar = out / 'classes.jar'
    with zipfile.ZipFile(class_jar, 'w') as archive:
        for path in classes.rglob('*.class'):
            archive.write(path, path.relative_to(classes))
    run(java, '-cp', tools / 'lib/d8.jar', 'com.android.tools.r8.D8', '--min-api', '26', '--lib', android, '--output', dex, class_jar)
    resources = out / 'resources'
    shutil.copytree(APP / 'res', resources)
    icon = resources / 'drawable-nodpi/baiz_mark.png'
    icon.parent.mkdir(parents=True)
    shutil.copyfile(BRAND_ICON, icon)
    compiled_resources = out / 'resources.zip'
    run(aapt, 'compile', '--dir', resources, '-o', compiled_resources)
    unsigned = out / 'unsigned.apk'
    run(aapt, 'link', '-I', android, '--manifest', APP / 'AndroidManifest.xml', '--min-sdk-version', '26', '--target-sdk-version', '35', '-o', unsigned, compiled_resources)
    with zipfile.ZipFile(unsigned, 'a') as archive:
        archive.write(dex / 'classes.dex', 'classes.dex')
        archive.writestr('assets/baiz-companion.json', json.dumps({'protocol': 2, 'capabilities': ['capture', 'ui', 'apps']}))
    aligned = out / 'aligned.apk'
    run(tools / ('zipalign' + suffix), '-p', '4', unsigned, aligned)
    result = ROOT / 'internal/companion/baiz-device.apk'
    sign_apk(java, keytool, tools / 'lib/apksigner.jar', aligned, result)
    manifest = {'package': 'com.baiz.capture', 'version': 8, 'sha256': hashlib.sha256(result.read_bytes()).hexdigest(), 'bytes': result.stat().st_size, 'license': 'AGPL-3.0', 'source': 'android-capture/', 'source_sha256': source_digest(), 'icon_source': str(BRAND_ICON.relative_to(ROOT)), 'protocol': 2, 'capabilities': ['capture', 'ui', 'apps']}
    (ROOT / 'internal/companion/bundle.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest), flush=True)

if __name__ == '__main__':
    main()

// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks/hooks.dart';
import 'package:kernoid_bridge/build.dart';

final _out = Directory.systemTemp.createTempSync('kernoid_bridge');

/// What Flutter tells a build hook about the system it builds for.
CodeConfig _config(OS os, Architecture architecture, {IOSSdk sdk = IOSSdk.iPhoneOS, bool compiler = true}) {
  final input = BuildInputBuilder()
    ..setupShared(
      packageRoot: Uri.directory('/package'),
      packageName: 'app',
      outputFile: _out.uri.resolve('output.json'),
      outputDirectoryShared: _out.uri.resolve('shared/'),
    )
    ..config.setupBuild(linkingEnabled: false)
    ..addExtension(
      CodeAssetExtension(
        targetOS: os,
        targetArchitecture: architecture,
        linkModePreference: LinkModePreference.dynamic,
        macOS: os == OS.macOS ? MacOSCodeConfig(deploymentVersion: AppleVersion(27)) : null,
        iOS: os == OS.iOS ? IOSCodeConfig(targetSdk: sdk, deploymentVersion: AppleVersion(27)) : null,
        android: os == OS.android ? AndroidCodeConfig(targetNdkApi: 33) : null,
        cCompiler: compiler
            ? CCompilerConfig(
                archiver: Uri.file('/ndk/bin/llvm-ar'),
                compiler: Uri.file('/ndk/bin/clang'),
                linker: Uri.file('/ndk/bin/ld.lld'),
              )
            : null,
      ),
    );
  return input.build().config.code;
}

void main() {
  tearDownAll(() => _out.deleteSync(recursive: true));

  test('SQLite for iOS is built without statfs', () async {
    final folder = _out.uri.resolve('with a space/');
    final told = await sqliteWithoutStatfs(
      folder,
      environment: {'LIBSQLITE3_FLAGS': '-DOTHER', 'C_INCLUDE_PATH': '/other'},
    );
    expect(told['LIBSQLITE3_FLAGS'], endsWith(' -DOTHER'));
    final [ours, other] = told['C_INCLUDE_PATH']!.split(':');
    expect(other, '/other');
    expect(File('$ours/kernoid_sqlite.h').existsSync(), isTrue);
    expect((await sqliteWithoutStatfs(folder, environment: {}))['LIBSQLITE3_FLAGS'], isNot(contains('null')));
    if (!Platform.isMacOS) return;
    // As SQLite calls it, in a file that takes the header in first and the system's afterwards.
    final source = File.fromUri(_out.uri.resolve('asks.c'))
      ..writeAsStringSync('''
#include "kernoid_sqlite.h"
#include <sys/mount.h>
int asks(int file) {
  struct statfs about;
  if( fstatfs(file, &about) == -1 ) return 1;
  return about.f_fstypename[0];
}
''');
    final object = '${_out.path}/asks.o';
    final built = await Process.run('/usr/bin/cc', ['-c', source.path, '-o', object], environment: told);
    expect(built.exitCode, 0, reason: '${built.stderr}');
    final calls = await Process.run('/usr/bin/nm', ['-u', object]);
    expect(calls.stdout, isNot(contains('statfs')));
  });

  test('each system and processor the apps are made for has its target', () {
    String triple(OS os, Architecture architecture, {IOSSdk sdk = IOSSdk.iPhoneOS}) =>
        RustTarget.of(_config(os, architecture, sdk: sdk)).triple;
    expect(triple(OS.macOS, Architecture.arm64), 'aarch64-apple-darwin');
    expect(triple(OS.iOS, Architecture.arm64), 'aarch64-apple-ios');
    expect(triple(OS.iOS, Architecture.arm64, sdk: IOSSdk.iPhoneSimulator), 'aarch64-apple-ios-sim');
    expect(triple(OS.android, Architecture.arm64), 'aarch64-linux-android');
    expect(triple(OS.linux, Architecture.x64), 'x86_64-unknown-linux-gnu');
    expect(triple(OS.linux, Architecture.arm64), 'aarch64-unknown-linux-gnu');
    expect(triple(OS.windows, Architecture.x64), 'x86_64-pc-windows-msvc');
    for (final (os, architecture) in [
      (OS.macOS, Architecture.x64),
      (OS.android, Architecture.arm),
      (OS.windows, Architecture.arm64),
    ]) {
      expect(() => RustTarget.of(_config(os, architecture)), throwsUnsupportedError);
    }
  });

  test('the oldest system the app runs on is the library\'s, too', () {
    expect(RustTarget.of(_config(OS.macOS, Architecture.arm64)).environment, {'MACOSX_DEPLOYMENT_TARGET': '27.0'});
    expect(RustTarget.of(_config(OS.iOS, Architecture.arm64)).environment, {'IPHONEOS_DEPLOYMENT_TARGET': '27.0'});
    final android = RustTarget.of(_config(OS.android, Architecture.arm64));
    expect(android.linkerArguments, contains('--target=aarch64-linux-android33'));
    expect(android.environment, {
      'CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER': '/ndk/bin/clang',
      'CC_aarch64_linux_android': '/ndk/bin/clang',
      'CXX_aarch64_linux_android': '/ndk/bin/clang++',
      'CFLAGS_aarch64_linux_android': '--target=aarch64-linux-android33',
      'CXXFLAGS_aarch64_linux_android': '--target=aarch64-linux-android33',
      'AR_aarch64_linux_android': '/ndk/bin/llvm-ar',
    });
    expect(() => RustTarget.of(_config(OS.android, Architecture.arm64, compiler: false)), throwsStateError);
  });

  test('cargo\'s notes name the files a library is made of', () {
    expect(
      sourcesOf(
        r'/out/liba.so: /src/lib.rs /with\ space/b.rs'
        '\n\n/src/lib.rs:\n',
      ),
      [Uri.file('/src/lib.rs'), Uri.file('/with space/b.rs')],
    );
    expect(sourcesOf(''), isEmpty);
    expect(sourcesOf('/out/liba.so:'), isEmpty);
    if (Platform.isWindows) {
      expect(sourcesOf(r'C:\out\a.dll: C:\src\lib.rs'), [Uri.file(r'C:\src\lib.rs')]);
    }
  });
}

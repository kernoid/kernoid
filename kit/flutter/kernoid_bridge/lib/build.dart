// SPDX-License-Identifier: MIT
/// Builds an app's one Rust library (KPR 0008, 21) – for a build hook, `hook/build.dart` of the package that holds it:
///
/// ```dart
/// void main(List<String> args) => buildRustLibrary(args, crate: '../kernoid_bridge/rust', library: 'kernoid_bridge');
/// ```
///
/// Flutter runs the hook for each processor it builds for and puts the library into the app, where `loadKernoid` finds
/// it by its name. Only for hooks: this runs in Dart alone, nothing of it is in the app.
library;

import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

/// The hook's `main`: builds the crate in the folder [crate] – seen from the hook's package – with cargo, as `library`
/// (its `[lib]` name), and hands it to Flutter.
///
/// The Rust is the one the crate's `rust-toolchain.toml` names, found through rustup, which gets the target if it is
/// missing; without rustup the `cargo` on the `PATH`. The library is always the optimised one: a hook is not told
/// whether the app is a debug build.
Future<void> buildRustLibrary(List<String> args, {required String crate, required String library}) =>
    build(args, (input, output) async {
      if (!input.config.buildCodeAssets) return;
      final code = input.config.code;
      final folder = Directory.fromUri(input.packageRoot.resolve('$crate/'));
      final target = RustTarget.of(code);
      final built = await _cargo(folder, library, target, code, input.outputDirectoryShared.resolve('cargo/'));
      output.assets.code.add(
        CodeAsset(
          package: input.packageName,
          name: library,
          linkMode: DynamicLoadingBundled(),
          file: built.library.absolute.uri,
        ),
      );
      output.dependencies.addAll([
        for (final name in ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'])
          if (File.fromUri(folder.uri.resolve(name)) case final file when file.existsSync()) file.absolute.uri,
        ...built.sources,
      ]);
    });

/// What cargo calls the system and processor Flutter builds for.
class RustTarget {
  /// Rust's name of it: `aarch64-apple-darwin`.
  final String triple;

  /// What cargo is told besides, in the environment.
  final Map<String, String> environment;

  /// What the linker is told.
  final List<String> linkerArguments;

  const RustTarget._(this.triple, {this.environment = const {}, this.linkerArguments = const []});

  /// The target of [code]; throws an [UnsupportedError] for one kernoid's apps are not made for.
  factory RustTarget.of(CodeConfig code) {
    // Flutter gives the library a name inside the app's bundle that is longer than the one it is linked with.
    const apple = ['-headerpad_max_install_names'];
    switch ((code.targetOS, code.targetArchitecture)) {
      case (OS.macOS, Architecture.arm64):
        return RustTarget._(
          'aarch64-apple-darwin',
          environment: {'MACOSX_DEPLOYMENT_TARGET': _version(code.macOS.deploymentVersion)},
          linkerArguments: apple,
        );
      case (OS.iOS, Architecture.arm64):
        return RustTarget._(
          code.iOS.targetSdk == IOSSdk.iPhoneSimulator ? 'aarch64-apple-ios-sim' : 'aarch64-apple-ios',
          environment: {'IPHONEOS_DEPLOYMENT_TARGET': _version(code.iOS.deploymentVersion)},
          linkerArguments: apple,
        );
      case (OS.android, Architecture.arm64):
        return _android('aarch64-linux-android', code);
      case (OS.linux, Architecture.x64):
        return const RustTarget._('x86_64-unknown-linux-gnu');
      case (OS.linux, Architecture.arm64):
        return const RustTarget._('aarch64-unknown-linux-gnu');
      case (OS.windows, Architecture.x64):
        return const RustTarget._('x86_64-pc-windows-msvc');
      case (final os, final architecture):
        throw UnsupportedError(
          'kernoid is not built for $os on $architecture, only for macOS, iOS and Android on arm64, Linux on x64 and '
          'arm64, Windows on x64: have the app leave the others out (kernoid_native/README.md)',
        );
    }
  }

  static String _version(AppleVersion version) => '${version.major}.${version.minor}';

  /// With the NDK's clang that Flutter names, for the oldest Android the app runs on.
  static RustTarget _android(String triple, CodeConfig code) {
    final tools = code.cCompiler ?? (throw StateError('Flutter names no NDK to build $triple with'));
    final clang = tools.compiler.toFilePath();
    final system = '--target=$triple${code.android.targetNdkApi}';
    final name = triple.replaceAll('-', '_');
    return RustTarget._(
      triple,
      environment: {
        'CARGO_TARGET_${name.toUpperCase()}_LINKER': clang,
        'CC_$name': clang,
        'CXX_$name': clang.replaceFirst(RegExp(r'clang(\.exe)?$'), Platform.isWindows ? 'clang++.exe' : 'clang++'),
        'CFLAGS_$name': system,
        'CXXFLAGS_$name': system,
        'AR_$name': tools.archiver.toFilePath(),
      },
      // Android 15 has devices with memory pages of 16 KB.
      linkerArguments: [system, '-Wl,-z,max-page-size=16384'],
    );
  }
}

Future<({File library, List<Uri> sources})> _cargo(
  Directory crate,
  String library,
  RustTarget target,
  CodeConfig code,
  Uri folder,
) async {
  final (cargo, environment) = await _toolchain(crate, target.triple);
  await _run(
    cargo,
    [
      'rustc', '--release', '--locked', '--lib', '--crate-type', 'cdylib', //
      '--target', target.triple, '--target-dir', folder.toFilePath(),
      '--',
      for (final argument in target.linkerArguments) ...['-C', 'link-arg=$argument'],
    ],
    crate,
    {
      ...environment,
      ...target.environment,
      if (code.targetOS == OS.iOS) ...await sqliteWithoutStatfs(folder.resolve('include/')),
    },
  );
  final built = folder.resolve('${target.triple}/release/');
  final file = File.fromUri(built.resolve(code.targetOS.dylibFileName(library)));
  if (!file.existsSync()) throw StateError('cargo built no ${file.path}: is $library the name of the crate\'s [lib]?');
  // Every file the library was made of, those of crates beside it, too, as cargo wrote them down.
  final notes = File.fromUri(built.resolve('${file.uri.pathSegments.last.replaceFirst(RegExp(r'\.\w+$'), '')}.d'));
  return (library: file, sources: notes.existsSync() ? sourcesOf(await notes.readAsString()) : const <Uri>[]);
}

/// What cargo is told in the environment so that the library's SQLite calls neither `statfs` nor `fstatfs`: on iOS Apple
/// wants a reason for them, and none on its list is what SQLite asks them, the kind of file system a file is on.
///
/// Without `SQLITE_ENABLE_LOCKING_STYLE` SQLite does not look for network drives, to lock files there in other ways. The
/// question left is whether a file is on a FAT drive, whose faults it works around: a header of ours, written into
/// [folder], answers no for it. Neither kind of drive holds an app's own files on iOS; on macOS one may, so SQLite stays as
/// it is there. [environment] is what holds already: its flags and folders are kept.
Future<Map<String, String>> sqliteWithoutStatfs(Uri folder, {Map<String, String>? environment}) async {
  final header = File.fromUri(folder.resolve('kernoid_sqlite.h'));
  await header.parent.create(recursive: true);
  await header.writeAsString(_sqliteHeader);
  final before = environment ?? Platform.environment;
  return {
    'LIBSQLITE3_FLAGS': [
      '-DSQLITE_ENABLE_LOCKING_STYLE=0',
      '-DSQLITE_CUSTOM_INCLUDE=kernoid_sqlite.h',
      ?before['LIBSQLITE3_FLAGS'],
    ].join(' '),
    'C_INCLUDE_PATH': [header.parent.path, ?before['C_INCLUDE_PATH']].join(':'),
  };
}

/// The system's own declaration comes first: what follows would garble it.
const _sqliteHeader = '''
/* SPDX-License-Identifier: MIT */
#include <string.h>
#include <sys/param.h>
#include <sys/mount.h>
#undef fstatfs
#define fstatfs(file, about) (memset((about), 0, sizeof *(about)), 0)
''';

/// The files that cargo's notes (`<library>.d`, in make's syntax) name as what a library was built from.
List<Uri> sourcesOf(String notes) {
  final line = notes.split('\n').first;
  final start = line.indexOf(RegExp(r':\s'));
  if (start < 0) return const [];
  return [
    for (final name in RegExp(r'(?:\\ |\S)+').allMatches(line.substring(start + 1)))
      Uri.file(name[0]!.replaceAll(r'\ ', ' ')),
  ];
}

/// The cargo to build with, and the environment in which it finds its own rustc – whatever other Rust comes first on
/// the `PATH`, as one of Homebrew has no other targets.
Future<(String, Map<String, String>)> _toolchain(Directory crate, String triple) async {
  final rustup = _find('rustup');
  if (rustup == null) {
    final cargo = _find('cargo');
    if (cargo == null) throw StateError('there is no Rust to build kernoid with: install rustup, https://rustup.rs');
    return (cargo, _path(cargo));
  }
  // Names the toolchain of the crate's rust-toolchain.toml, and gets it if need be.
  final cargo = (await _run(rustup, ['which', 'cargo'], crate, const {})).trim();
  final installed = await _run(rustup, ['target', 'list', '--installed'], crate, const {});
  if (!installed.split('\n').map((line) => line.trim()).contains(triple)) {
    await _run(rustup, ['target', 'add', triple], crate, const {});
  }
  return (cargo, _path(cargo));
}

/// The `PATH` for a cargo: its own programs come first.
Map<String, String> _path(String cargo) {
  final path = [
    File(cargo).parent.path,
    // In a build phase of Xcode's the first `cc` is one that knows no SDK: the system's own finds it.
    if (Platform.isMacOS) '/usr/bin',
    ?Platform.environment['PATH'],
  ];
  return {'PATH': path.join(Platform.isWindows ? ';' : ':')};
}

/// A program on the `PATH`, or where rustup puts its own: Xcode and Android Studio do not read a shell's settings.
String? _find(String program) {
  final environment = Platform.environment;
  final home = environment['CARGO_HOME'] ?? '${environment[Platform.isWindows ? 'USERPROFILE' : 'HOME'] ?? ''}/.cargo';
  final name = Platform.isWindows ? '$program.exe' : program;
  for (final folder in [...?environment['PATH']?.split(Platform.isWindows ? ';' : ':'), '$home/bin']) {
    final file = File('$folder${Platform.pathSeparator}$name');
    if (folder.isNotEmpty && file.existsSync()) return file.path;
  }
  return null;
}

Future<String> _run(String program, List<String> arguments, Directory folder, Map<String, String> environment) async {
  final result = await Process.run(program, arguments, workingDirectory: folder.path, environment: environment);
  if (result.exitCode != 0) {
    throw ProcessException(program, arguments, '${result.stderr}', result.exitCode);
  }
  return '${result.stdout}';
}

// SPDX-License-Identifier: MIT
/// Puts Apple's privacy manifest into the framework of an app's Rust library – for a build phase of an iOS app in Xcode,
/// below Flutter's "Thin Binary":
///
/// ```sh
/// "$FLUTTER_ROOT/bin/dart" --packages="$SRCROOT/../.dart_tool/package_config.json" package:kernoid_bridge/privacy.dart kernoid_bridge
/// ```
///
/// Apple asks for the file in the bundle of the library itself, not the app's. Flutter makes that bundle from what a build
/// hook gives it, and a hook can give it no other file (https://github.com/flutter/flutter/issues/140966). Once it can,
/// `build.dart` hands the file over and this phase goes.
library;

import 'dart:io';
import 'dart:isolate';

/// With the library's name (`[lib]` of its crate) and, for a crate that calls more of what Apple asks about than
/// kernoid's, the path of a manifest of its own that names all of it.
Future<void> main(List<String> args) async {
  if (args.isEmpty || args.length > 2) {
    stderr.writeln('error: privacy.dart wants the name of the library and, if it has its own, its manifest');
    exit(64);
  }
  try {
    final manifest = args.length == 2 ? File(args[1]) : await kernoidManifest();
    await addPrivacyManifest(args[0], manifest: manifest, environment: Platform.environment);
  } on Exception catch (error) {
    // Xcode shows lines that begin so.
    stderr.writeln('error: $error');
    exit(1);
  }
}

/// The manifest of kernoid's own library.
Future<File> kernoidManifest() async => File.fromUri(
  (await Isolate.resolvePackageUri(Uri.parse('package:kernoid_bridge/PrivacyInfo.xcprivacy'))) ??
      (throw const FileSystemException('kernoid_bridge is not among the packages of the app')),
);

/// Copies [manifest] into the framework of [library] in the app that Xcode builds, as its [environment] says, and signs
/// the framework again, with Xcode's identity or, without one, as Flutter does, for this machine alone.
Future<void> addPrivacyManifest(
  String library, {
  required File manifest,
  required Map<String, String> environment,
  Future<ProcessResult> Function(String, List<String>) run = Process.run,
}) async {
  final app = environment['TARGET_BUILD_DIR'], frameworks = environment['FRAMEWORKS_FOLDER_PATH'];
  if (app == null || frameworks == null) throw const FormatException('this is for a build phase of Xcode');
  final framework = Directory('$app/$frameworks/$library.framework');
  if (!framework.existsSync()) {
    throw FileSystemException('no such framework: is this phase below "Thin Binary"?', framework.path);
  }
  await manifest.copy('${framework.path}/PrivacyInfo.xcprivacy');
  final given = environment['CODE_SIGNING_REQUIRED'] == 'NO' ? '' : environment['EXPANDED_CODE_SIGN_IDENTITY'] ?? '';
  final identity = given.isEmpty ? '-' : given;
  final arguments = [
    'codesign',
    '--force',
    '--sign',
    identity,
    if (environment['CONFIGURATION'] != 'Release') '--timestamp=none',
    framework.path,
  ];
  final signed = await run('xcrun', arguments);
  if (signed.exitCode != 0) throw ProcessException('xcrun', arguments, '${signed.stderr}', signed.exitCode);
}

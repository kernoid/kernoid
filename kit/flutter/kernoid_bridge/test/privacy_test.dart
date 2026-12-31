// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_bridge/privacy.dart';

void main() {
  final manifest = File('lib/PrivacyInfo.xcprivacy');
  late Directory app;
  late Directory framework;
  late List<List<String>> runs;

  setUp(() {
    app = Directory.systemTemp.createTempSync('kernoid_privacy');
    framework = Directory('${app.path}/Runner.app/Frameworks/kernoid_bridge.framework')..createSync(recursive: true);
    runs = [];
  });
  tearDown(() => app.deleteSync(recursive: true));

  Future<void> add(String library, [Map<String, String> more = const {}, int exitCode = 0]) => addPrivacyManifest(
    library,
    manifest: manifest,
    environment: {
      'TARGET_BUILD_DIR': app.path,
      'FRAMEWORKS_FOLDER_PATH': 'Runner.app/Frameworks',
      'CONFIGURATION': 'Release',
      ...more,
    },
    run: (program, arguments) async {
      runs.add([program, ...arguments]);
      return ProcessResult(0, exitCode, '', 'no identity');
    },
  );

  test('the manifest goes to the root of the framework, which is signed again', () async {
    await add('kernoid_bridge', {'EXPANDED_CODE_SIGN_IDENTITY': 'ABC'});
    expect(File('${framework.path}/PrivacyInfo.xcprivacy').readAsStringSync(), manifest.readAsStringSync());
    expect(runs, [
      ['xcrun', 'codesign', '--force', '--sign', 'ABC', framework.path],
    ]);
  });

  test('without an identity it is signed for this machine alone', () async {
    await add('kernoid_bridge');
    await add('kernoid_bridge', {'EXPANDED_CODE_SIGN_IDENTITY': 'ABC', 'CODE_SIGNING_REQUIRED': 'NO'});
    expect([for (final run in runs) run[4]], ['-', '-']);
  });

  test('what goes wrong stops the build', () async {
    await expectLater(add('another'), throwsA(isA<FileSystemException>()));
    await expectLater(add('kernoid_bridge', {}, 1), throwsA(isA<ProcessException>()));
    await expectLater(
      addPrivacyManifest('kernoid_bridge', manifest: manifest, environment: {}),
      throwsA(isA<FormatException>()),
    );
  });

  test('the manifest is a property list with nothing but what is true of the library', () async {
    final text = manifest.readAsStringSync();
    expect(RegExp(r'<string>(.*)</string>').allMatches(text).map((match) => match[1]), [
      'NSPrivacyAccessedAPICategoryFileTimestamp',
      'C617.1',
    ]);
    if (Platform.isMacOS) {
      final read = await Process.run('plutil', ['-lint', manifest.path]);
      expect(read.exitCode, 0, reason: '${read.stdout}');
    }
  });
}

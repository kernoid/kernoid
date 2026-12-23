// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

/// Too dark for text on the dark look.
const _red = Color(0xFF8C1D18);
const _light = Color(0xFFFF8A80);

/// Everything of the design system that draws text or icons in the accent, with a field that has the focus.
Future<void> _pump(WidgetTester tester, KBrand brand, KThemeMode mode) async {
  await tester.pumpWidget(const SizedBox());
  await tester.pumpWidget(
    KApp(
      mode: mode,
      brand: brand,
      onGenerateTitle: (_) => 'test',
      localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: KScaffold(
        body: ListView(
          children: [
            const KTextField(label: 'Name', icon: KIcons.search, autofocus: true),
            KSideItem(icon: KIcons.bell, label: 'Notices', count: 3, selected: true, onTap: () {}),
            KIconButton(icon: KIcons.list, tooltip: 'List', active: true, onPressed: () {}),
            KSection(
              title: 'Section',
              icon: KIcons.lock,
              child: const KBadge('preview', icon: KIcons.check),
            ),
            KChip(label: 'chosen', selected: true, onTap: () {}),
            const KWordmark(size: 20),
            KButton(label: 'Save', icon: KIcons.check, tone: KTone.primary, onPressed: () {}),
          ],
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

/// The colours of all text on the screen – icons are text of the icon font.
Set<Color> _inks(WidgetTester tester) {
  final colors = <Color>{};
  for (final text in tester.widgetList<RichText>(find.byType(RichText))) {
    void visit(InlineSpan span, Color? inherited) {
      final color = span.style?.color ?? inherited;
      if (color != null) colors.add(color);
      if (span is TextSpan) {
        for (final child in span.children ?? const <InlineSpan>[]) {
          visit(child, color);
        }
      }
    }

    visit(text.text, null);
  }
  return colors;
}

Color? _icon(WidgetTester tester, IconData icon) => tester.widget<Icon>(find.byIcon(icon).first).color;

void main() {
  test('small accents take the accent unless a look names a colour of their own', () {
    for (final k in [KTokens.lightTokens, KTokens.darkTokens]) {
      expect(k.accentSmall, k.accent);
      expect(k.copyWith(accent: _red).accentSmall, _red);
      expect(k.copyWith(accentSmall: _light).accent, k.accent);
      expect(k.copyWith(accentSmall: _light).copyWith(accent: _red).accentSmall, _light);
    }
  });

  testWidgets('no text or icon is in an accent that only fills surfaces', (tester) async {
    final brand = KBrand(
      dark: KTokens.darkTokens.copyWith(accent: _red, accentSmall: _light),
    );
    await _pump(tester, brand, KThemeMode.dark);
    expect(_inks(tester), contains(_light));
    expect(_inks(tester), isNot(contains(_red)));
    expect(tester.widget<Text>(find.text('Name')).style?.color, _light);
    for (final icon in [KIcons.search, KIcons.bell, KIcons.list, KIcons.lock]) {
      expect(_icon(tester, icon), _light);
    }
    // The button is still filled with it.
    expect(
      find.byWidgetPredicate(
        (w) =>
            w is AnimatedContainer && w.decoration is BoxDecoration && (w.decoration! as BoxDecoration).color == _red,
      ),
      findsWidgets,
    );
  });

  testWidgets("without one, small accents are in kernoid's accent as before", (tester) async {
    for (final (mode, k) in [(KThemeMode.dark, KTokens.darkTokens), (KThemeMode.light, KTokens.lightTokens)]) {
      await _pump(tester, KBrand.kernoid, mode);
      expect(tester.widget<Text>(find.text('Name')).style?.color, k.accent);
      for (final icon in [KIcons.search, KIcons.bell, KIcons.list, KIcons.lock]) {
        expect(_icon(tester, icon), k.accent);
      }
    }
  });

  test("no package of the kit draws an icon or a text style in the accent itself", () {
    final small = RegExp(r"(\bIcon\(|TextStyle\(|KText\.\w+\(|\.copyWith\(color:)[^;]*?\.accent\b");
    final found = [
      for (final package in Directory('..').listSync().whereType<Directory>())
        if (Directory('${package.path}/lib') case final lib when lib.existsSync())
          for (final file in lib.listSync(recursive: true).whereType<File>())
            if (file.path.endsWith('.dart'))
              for (final (i, line) in file.readAsLinesSync().indexed)
                if (small.hasMatch(line)) '${file.path}:${i + 1}',
    ];
    expect(found, isEmpty);
  });
}

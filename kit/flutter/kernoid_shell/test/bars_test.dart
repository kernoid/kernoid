// SPDX-License-Identifier: MIT
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

void main() {
  testWidgets('the bar on top grows by the status bar and keeps its room', (tester) async {
    Future<Rect> title(double status) async {
      await tester.pumpWidget(
        KApp(
          mode: KThemeMode.light,
          onGenerateTitle: (_) => 'test',
          localizationsDelegates: const [AppLocalizations.delegate, GlobalWidgetsLocalizations.delegate],
          supportedLocales: AppLocalizations.supportedLocales,
          home: Builder(
            builder: (context) => MediaQuery(
              data: MediaQuery.of(context).copyWith(padding: EdgeInsets.only(top: status)),
              child: const KScaffold(
                topBar: KTopBar(title: 'Page'),
                body: SizedBox(),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.getSize(find.byType(KTopBar)).height, KSize.bar + status);
      return tester.getRect(find.text('Page'));
    }

    final without = await title(0);
    // A phone's status bar is higher than the bar itself.
    final below = await title(59);
    expect(below, without.shift(const Offset(0, 59)));
  });

  test('initials and colours of people as the web app has them', () {
    expect(KAvatar.initials('Bob Baumann'), 'BB');
    expect(KAvatar.initials('bob@demo.localhost'), 'B');
    expect(KAvatar.initials('eva.maria_kern@demo.localhost'), 'EK');
    expect(KAvatar.initials(' '), '?');
    // As ui/Avatar.svelte computes it: 32 bits, unsigned.
    expect(KAvatar.hue('Bob@demo.localhost'), KAvatar.hue('bob@demo.localhost'));
    expect(KAvatar.hue('bob@demo.localhost'), 35);
  });
}

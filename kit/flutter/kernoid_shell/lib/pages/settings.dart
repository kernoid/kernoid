// SPDX-License-Identifier: MIT
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

import '../app/appearance.dart';

/// What is set on this device alone, for an app that does not offer the login in its bars (KPR 0008, 19): the part of
/// the account page that is about no account.
class SettingsPage extends StatelessWidget {
  const SettingsPage({super.key, this.notice, this.onSignIn});

  /// Why a login kept from before could not be resumed. Only then the page offers to sign in again.
  final String? notice;
  final void Function(BuildContext context)? onSignIn;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return KScaffold(
      background: context.k.bg,
      topBar: KTopBar(title: l.settings, leading: const SizedBox(width: 6)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 720),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (notice case final notice?)
                    KSection(
                      title: l.account,
                      icon: KIcons.circleUser,
                      description: notice,
                      child: Align(
                        alignment: Alignment.centerLeft,
                        child: KButton(
                          key: const ValueKey('sign-in-again'),
                          label: l.signIn,
                          icon: KIcons.logIn,
                          onPressed: onSignIn == null ? null : () => onSignIn!(context),
                        ),
                      ),
                    ),
                  const AppearanceSection(),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Light, dark or as the system – kept on this device.
class AppearanceSection extends StatelessWidget {
  const AppearanceSection({super.key});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return KSection(
      title: l.appearance,
      icon: KIcons.sunMoon,
      description: l.appearanceHint,
      child: ValueListenableBuilder<KThemeMode>(
        valueListenable: Appearance.mode,
        builder: (context, mode, _) => Align(
          alignment: Alignment.centerLeft,
          child: KSegmented<KThemeMode>(
            options: [
              (KThemeMode.system, l.themeSystem),
              (KThemeMode.light, l.themeLight),
              (KThemeMode.dark, l.themeDark),
            ],
            value: mode,
            onChanged: Appearance.set,
          ),
        ),
      ),
    );
  }
}

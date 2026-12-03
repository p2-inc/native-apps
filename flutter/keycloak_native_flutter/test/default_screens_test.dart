// Every default screen over a recorded transcript (spec/18 §7): the widgets, the controller and the
// ceremonies' routing against what the server recorded.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:keycloak_native_flutter/keycloak_native_flutter.dart';

import 'support/transcript_host.dart';

class _Login {
  _Login(this.tester, this.host, this.results);

  final WidgetTester tester;
  final TranscriptHostApi host;
  final List<NativeLoginResult> results;

  Future<void> type(String key, String text) async {
    await tester.enterText(find.byKey(ValueKey(key)), text);
    await tester.pump();
  }

  Future<void> tap(Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  Future<void> tapKey(String key) => tap(find.byKey(ValueKey(key)));
  Future<void> tapText(String text) => tap(find.text(text));

  /// The view keeps a progress indicator once finished, so the last step pumps instead of settling.
  Future<void> tapLast(Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    for (var i = 0; i < 5; i++) {
      await tester.pump();
    }
  }

  /// Types [digits] on the PIN keypad; with [last] the final key is the one that finishes the login.
  Future<void> pin(String digits, {bool last = false}) async {
    for (var i = 0; i < digits.length; i++) {
      final key = find.byKey(ValueKey('pinKey-${digits[i]}'));
      if (last && i == digits.length - 1) {
        await tapLast(key);
      } else {
        await tap(key);
      }
    }
  }

  Future<void> signIn(String username) async {
    await type('username', username);
    await tapText('Continue');
    await type('password', 'secret');
    await tap(find.widgetWithText(FilledButton, 'Sign in'));
  }
}

Future<_Login> _pump(
  WidgetTester tester,
  String transcript, {
  required String clientId,
  NativeLoginStrings? strings,
  bool autoSelectPasskey = false,
  SavedPasswordMessageFactory? saved,
  LoginParameters parameters = const LoginParameters(scope: 'openid profile', deviceName: 'NativeAuthIT'),
  void Function(Map<String, Object?> transcript)? edit,
}) async {
  final recording = loadTranscript(transcript);
  edit?.call(recording);
  final host = TranscriptHostApi(recording);
  if (saved != null) host.savedPassword = saved();
  late KeycloakNative kc;
  late NativeLoginFlow flow;
  await tester.runAsync(() async {
    kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: clientId, hostApi: host);
    flow = await kc.authentication.startLogin(parameters);
  });
  final results = <NativeLoginResult>[];
  await tester.binding.setSurfaceSize(const Size(800, 1400));
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(body: NativeLoginView(kc: kc, flow: flow, onResult: results.add, autoSelectPasskey: autoSelectPasskey, strings: strings)),
    ),
  );
  await tester.pumpAndSettle();
  return _Login(tester, host, results);
}

typedef SavedPasswordMessageFactory = dynamic Function();

void main() {
  testWidgets('otp: the code is sent on request, then verified', (tester) async {
    final login = await _pump(tester, 'OtpIT.aliceChoosesBetweenTotpAndEmailAndTheCodeIsOnlySentOnRequest', clientId: 'demo-native-otp');
    await login.signIn('alice');
    expect(find.text('Authenticator code'), findsOneWidget);
    await login.tapKey('switchTo-otp');
    expect(find.text('Email code'), findsOneWidget);
    await login.tapKey('otpSend');
    expect(find.byKey(const ValueKey('otp')), findsOneWidget);
    await login.type('otp', '123456');
    await login.tapLast(find.text('Verify'));
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('recovery_code: a wrong code shows the descriptor error, the next one signs in', (tester) async {
    final login = await _pump(tester, 'RecoveryCodeIT.ivyUsesRecoveryCodesUntilTheyRunOut', clientId: 'demo-native');
    await login.signIn('ivy');
    await login.tapKey('switchTo-recovery_code');
    expect(find.text('Recovery code'), findsOneWidget);
    await login.type('recoveryCode', 'AAAA-BBBB-CCCC');
    await login.tap(find.widgetWithText(FilledButton, 'Sign in'));
    expect(find.byKey(const ValueKey('challengeError')), findsOneWidget);
    await login.type('recoveryCode', 'DDDD-EEEE-FFFF');
    await login.tapLast(find.widgetWithText(FilledButton, 'Sign in'));
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('update_password: errors stay on the screen until the policy accepts the password', (tester) async {
    final login = await _pump(tester, 'RequiredActionsIT.carolUpdatesHerPasswordInBand', clientId: 'demo-native');
    await login.signIn('carol');
    expect(find.text('Choose a new password'), findsOneWidget);
    // The button stays off until both fields match.
    await login.type('newPassword', 'one');
    await login.type('newPasswordConfirm', 'two');
    expect(find.text('Passwords do not match'), findsOneWidget);
    for (var attempt = 0; attempt < 3; attempt++) {
      await login.type('newPassword', 'n3w-Passw0rd');
      await login.type('newPasswordConfirm', 'n3w-Passw0rd');
      await login.tapKey('updatePassword');
      expect(find.byKey(const ValueKey('challengeError')), findsOneWidget);
    }
    await login.type('newPassword', 'n3w-Passw0rd');
    await login.type('newPasswordConfirm', 'n3w-Passw0rd');
    await login.tapLast(find.byKey(const ValueKey('updatePassword')));
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('verify_email: resend too soon, a wrong code, the right one', (tester) async {
    final login = await _pump(tester, 'RequiredActionsIT.graceVerifiesHerEmailWithACode', clientId: 'demo-native');
    await login.signIn('grace');
    expect(find.text('Verify your email'), findsOneWidget);
    await login.tapKey('verifyEmailResend');
    expect(find.byKey(const ValueKey('challengeError')), findsOneWidget);
    await login.type('verifyEmailCode', '000000');
    await login.tapText('Verify');
    await login.type('verifyEmailCode', '123456');
    await login.tapLast(find.text('Verify'));
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('terms: accepting continues', (tester) async {
    final host = TranscriptHostApi(loadTranscript('RequiredActionsIT.hankMustAcceptTheTermsAndDecliningEndsTheLogin'))..skipTo(5);
    late KeycloakNative kc;
    late NativeLoginFlow flow;
    await tester.runAsync(() async {
      kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: 'demo-native', hostApi: host);
      flow = await kc.authentication.startLogin(const LoginParameters(scope: 'openid profile', deviceName: 'NativeAuthIT'));
    });
    final results = <NativeLoginResult>[];
    await tester.binding.setSurfaceSize(const Size(800, 1400));
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: NativeLoginView(kc: kc, flow: flow, onResult: results.add))));
    await tester.pumpAndSettle();
    final login = _Login(tester, host, results);
    await login.signIn('hank');
    expect(find.text('Terms and conditions'), findsOneWidget);
    await login.tapLast(find.byKey(const ValueKey('acceptTerms')));
    expect(results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('push_enrollment: enrolls through the native ceremony, retrying after an error', (tester) async {
    final login = await _pump(tester, 'PushMfaIT.judyEnrolsMidFlowThroughTheNativeRequiredAction', clientId: 'demo-native');
    await login.signIn('judy');
    expect(find.text('Set up sign-in approvals'), findsOneWidget);
    await login.tapKey('pushEnroll');
    expect(find.byKey(const ValueKey('challengeError')), findsOneWidget);
    await login.type('pushDeviceLabel', 'Judy Pixel');
    await login.tapLast(find.byKey(const ValueKey('pushEnroll')));
    expect(login.host.calls, ['enrollPush:This device:none', 'enrollPush:Judy Pixel:none']);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('passkey: a discoverable passkey first, then the second factor', (tester) async {
    final login = await _pump(tester, 'PasskeyIT.discoverableLoginWithUserHandle', clientId: 'demo-native-passkey');
    expect(find.text('Sign in with a passkey'), findsOneWidget);
    expect(find.byKey(const ValueKey('switchTo-username')), findsOneWidget);
    await login.tapKey('usePasskey');
    expect(find.text('Authenticator code'), findsOneWidget);
    await login.type('totp', '123456');
    await login.tapLast(find.text('Verify'));
    expect(login.host.calls, ['usePasskey']);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('autoSelectPasskey runs the ceremony without a tap', (tester) async {
    final login = await _pump(tester, 'PasskeyIT.discoverableLoginWithUserHandle', clientId: 'demo-native-passkey', autoSelectPasskey: true);
    expect(login.host.calls, ['usePasskey']);
    expect(find.text('Authenticator code'), findsOneWidget);
  });

  testWidgets('passkey_registration: "Not now" declines an optional enrollment', (tester) async {
    final login = await _pump(tester, 'EnrolOnFirstLoginIT.bobMayDeclineAnOptionalEnrolmentAndIsOfferedItAgainAtTheNextLogin', clientId: 'demo-native');
    await login.signIn('bob');
    expect(find.text('Create a passkey'), findsOneWidget);
    await login.tapLast(find.byKey(const ValueKey('skipChallenge')));
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('passkey_registration: creates the passkey with its label', (tester) async {
    final login = await _pump(tester, 'EnrolOnFirstLoginIT.bobEnrolsAPasskeyRightAfterHisFirstPasswordLogin', clientId: 'demo-native');
    await login.signIn('bob');
    await login.type('passkeyLabel', 'Bob phone');
    await login.tapLast(find.byKey(const ValueKey('createPasskey')));
    expect(login.host.calls, ['registerPasskey:Bob phone']);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('push: the request is sent on demand and the number shown', (tester) async {
    final login = await _pump(tester, 'PushMfaIT.scenarioB_aNativeLoginOffersPushWithNumberMatch', clientId: 'demo-native');
    await login.signIn('alice');
    await login.tapKey('switchTo-push');
    expect(find.text('Approve on your phone'), findsWidgets);
    // The waiting indicator spins and the screen polls, so this pumps instead of settling.
    await tester.tap(find.byKey(const ValueKey('pushSend')));
    for (var i = 0; i < 5; i++) {
      await tester.pump();
    }
    expect(find.byKey(const ValueKey('pushNumber')), findsOneWidget);
    expect(find.byKey(const ValueKey('pushWaiting')), findsOneWidget);
    // The screen polls at poll_interval (3 s).
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(login.host.consumed, 5);
    // Leave the screen before the next poll: the rest of the transcript is the phone's part.
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a saved password answers username and password, a typed one is offered for saving', (tester) async {
    final login = await _pump(
      tester,
      'NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri',
      clientId: 'demo-native',
      saved: () => null,
    );
    // Without a saved password the sheet is "cancelled": the screen stays.
    await login.tapKey('useSavedPassword');
    expect(find.text('Sign in'), findsWidgets);
    await login.signIn('alice');
    await login.type('totp', '123456');
    await login.tapLast(find.text('Verify'));
    expect(login.results.single, isA<NativeLoginAuthorized>());
    expect(login.host.savedPasswords, [('alice', 'secret')]);
  });

  // PinIT's recordings on demo-native-pin.
  testWidgets('pin: a wrong PIN shows the localized error and the attempts left, the next one signs in', (tester) async {
    final login = await _pump(tester, 'PinIT.piaSignsInWithHerPinAfterAWrongOne', clientId: 'demo-native-pin');
    await login.signIn('pia');
    expect(find.text('Enter your PIN'), findsOneWidget);
    expect(find.bySemanticsLabel('0 of 4 digits entered'), findsOneWidget);
    await login.pin('19');
    await login.tapKey('pinDelete');
    expect(find.bySemanticsLabel('1 of 4 digits entered'), findsOneWidget);
    await login.pin('000');
    expect(find.text('Incorrect PIN'), findsOneWidget);
    expect(find.text('Invalid PIN'), findsNothing);
    expect(find.text('2 attempts left'), findsOneWidget);
    expect(find.bySemanticsLabel('0 of 4 digits entered'), findsOneWidget);
    await login.pin('2580', last: true);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('pin: a locked PIN explains the reset and leaves only cancel', (tester) async {
    final login = await _pump(tester, 'PinIT.aLockedPinCanOnlyBeCancelled', clientId: 'demo-native-pin');
    await login.signIn('rita');
    await login.pin('0001');
    expect(find.text('2 attempts left'), findsOneWidget);
    await login.pin('0002');
    expect(find.text('1 attempt left'), findsOneWidget);
    await login.pin('0009');
    expect(find.text('PIN locked'), findsOneWidget);
    expect(find.text('Too many incorrect PINs.'), findsOneWidget);
    expect(find.byKey(const ValueKey('pinLocked')), findsOneWidget);
    expect(find.byKey(const ValueKey('pinKey-1')), findsNothing);
    expect(find.byKey(const ValueKey('retryRemaining')), findsNothing);
    await login.tapLast(find.text('Cancel'));
    expect(login.results.single, isA<NativeLoginCancelled>());
  });

  testWidgets('pin_setup: a local mismatch starts over; server errors are localized until a PIN is accepted', (tester) async {
    final login = await _pump(tester, 'PinIT.peteSetsAPinInBand', clientId: 'demo-native-pin');
    await login.signIn('pete');
    expect(find.text('Choose a PIN'), findsOneWidget);
    // A local mismatch never reaches the server.
    await login.pin('1111');
    expect(find.text('Confirm your PIN'), findsOneWidget);
    await login.pin('2222');
    expect(find.byKey(const ValueKey('pinMismatch')), findsOneWidget);
    expect(find.text('Choose a PIN'), findsOneWidget);
    // Deleting past the start of the confirmation goes back to the first entry.
    await login.pin('1111');
    await login.tapKey('pinDelete');
    expect(find.text('Choose a PIN'), findsOneWidget);
    // The recording masks the PINs, so its server answers come back in order: missing_credential,
    // pin_mismatch, weak_pin, invalid_format, then success. Each is shown in the screen's own words.
    await login.pin('25802580');
    expect(find.text('Enter your PIN.'), findsOneWidget);
    await login.pin('25802580');
    expect(find.text('The PINs do not match. Try again.'), findsOneWidget);
    await login.pin('12341234');
    expect(find.text('This PIN is too easy to guess. Choose another one.'), findsOneWidget);
    await login.pin('25802580');
    expect(find.text('The PIN must be exactly 4 digits.'), findsOneWidget);
    await login.pin('25802580', last: true);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  // OrganizationIT's recordings on demo-native-org, started like the test app with prompt=select_account.
  const orgLogin = LoginParameters(scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account');
  const acme = '35e240f1-be7a-4076-823d-48dad9ad681a';
  const globex = '43ee9a11-94ec-450c-8a51-629285d56206';

  /// The exchange with [seq] of a recording, its request form and its response JSON.
  Map<String, Object?> exchange(Map<String, Object?> transcript, int seq) =>
      ((transcript['exchanges'] as List).firstWhere((e) => (e as Map)['seq'] == seq) as Map).cast<String, Object?>();
  Map<String, Object?> form(Map<String, Object?> e) => ((e['request'] as Map)['form'] as Map).cast<String, Object?>();
  Map<String, Object?> firstParams(Map<String, Object?> e) =>
      ((((e['response'] as Map)['json'] as Map)['challenges'] as List).first as Map)['params'] as Map<String, Object?>;

  testWidgets('organization_select: a choice is needed, server errors are localized, then the chosen one signs in', (tester) async {
    final login = await _pump(
      tester,
      'OrganizationIT.olgaPicksAnOrganization',
      clientId: 'demo-native-org',
      parameters: orgLogin,
      // The recording answers an empty organization_id, then an unknown one, which the screen cannot
      // send: those two values are masked, so the recorded errors come back for the screen's answers.
      edit: (t) {
        for (final seq in [4, 5]) {
          form(exchange(t, seq))['organization_id'] = '***';
        }
      },
    );
    await login.signIn('olga');
    expect(find.text('Choose an organization'), findsOneWidget);
    expect(find.text('Select the organization to sign in to.'), findsOneWidget);
    expect(find.text('Acme Inc.'), findsOneWidget);
    expect(find.text('Globex Corporation'), findsOneWidget);
    // No active organization: nothing is preselected and Continue waits for a choice.
    final button = find.byKey(const ValueKey('selectOrganization'));
    expect(tester.widget<FilledButton>(button).onPressed, isNull);
    await login.tapKey('organization-$acme');
    expect(tester.widget<FilledButton>(button).onPressed, isNotNull);
    await login.tap(button);
    expect(find.text('Choose an organization to continue.'), findsOneWidget);
    expect(find.text('organization_id is required'), findsNothing);
    await login.tap(button);
    expect(find.text('You are not a member of that organization. Choose another one.'), findsOneWidget);
    expect(find.byKey(const ValueKey('retryRemaining')), findsNothing);
    await login.tapKey('organization-$globex');
    await login.tapLast(button);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('organization_select: the active organization is preselected; German texts', (tester) async {
    final login = await _pump(
      tester,
      'OrganizationIT.olgaPicksAnOrganization',
      clientId: 'demo-native-org',
      parameters: orgLogin,
      strings: const NativeLoginStringsDe(),
      // The recording has no active organization yet; give it one.
      edit: (t) => firstParams(exchange(t, 3))['active_id'] = globex,
    );
    await login.type('username', 'olga');
    await login.tapText('Weiter');
    await login.type('password', 'secret');
    await login.tap(find.widgetWithText(FilledButton, 'Anmelden'));
    expect(find.text('Organisation auswählen'), findsOneWidget);
    expect(find.text('Wählen Sie die Organisation, bei der Sie sich anmelden möchten.'), findsOneWidget);
    expect(tester.widget<RadioGroup<String>>(find.byType(RadioGroup<String>)).groupValue, globex);
    expect(tester.widget<FilledButton>(find.byKey(const ValueKey('selectOrganization'))).onPressed, isNotNull);
    expect(find.widgetWithText(FilledButton, 'Weiter'), findsOneWidget);
  });

  testWidgets('organization_select: a user without an organization ends with access_denied', (tester) async {
    final login = await _pump(tester, 'OrganizationIT.ottoHasNoOrganization', clientId: 'demo-native-org', parameters: orgLogin);
    await login.type('username', 'otto');
    await login.tapText('Continue');
    await login.type('password', 'secret');
    await login.tapLast(find.widgetWithText(FilledButton, 'Sign in'));
    expect(
      login.results.single,
      isA<NativeLoginFailed>()
          .having((r) => r.error.code, 'code', NativeAuthErrorCode.accessDenied)
          .having((r) => r.error.description, 'description', 'The user is not a member of any organization'),
    );
  });

  // MagicLinkIT's recordings on demo-native-magic-link: bob's password set also offers magic_link.
  /// The magic_link descriptor of the response to [seq].
  Map<String, Object?> magicLinkParams(Map<String, Object?> transcript, int seq) {
    final challenges = (((exchange(transcript, seq)['response'] as Map)['json'] as Map)['challenges'] as List).cast<Map>();
    return challenges.singleWhere((c) => c['type'] == 'magic_link')['params'] as Map<String, Object?>;
  }

  Future<void> pumpFrames(WidgetTester tester) async {
    for (var i = 0; i < 5; i++) {
      await tester.pump();
    }
  }

  testWidgets('magic_link: sent from "Try another way", polled on poll_interval, Check now once the link was opened', (tester) async {
    final login = await _pump(tester, 'MagicLinkIT.bobSignsInWithTheEmailedLink', clientId: 'demo-native-magic-link');
    await login.type('username', 'bob');
    await login.tapText('Continue');
    expect(find.text('Email me a sign-in link'), findsOneWidget);
    await login.tapKey('switchTo-magic_link');
    expect(find.text('Sign in with a link'), findsOneWidget);
    expect(find.text('We can email a sign-in link to b***@example.com.'), findsOneWidget);
    expect(find.byKey(const ValueKey('magicLinkPoll')), findsNothing);
    // Nothing is sent or polled before the user asks.
    await tester.pump(const Duration(seconds: 5));
    expect(login.host.consumed, 2);
    // The waiting indicator spins and the screen polls, so this pumps instead of settling.
    await tester.tap(find.widgetWithText(FilledButton, 'Email me a link'));
    await pumpFrames(tester);
    expect(login.host.consumed, 3);
    expect(find.text('We emailed a sign-in link to b***@example.com. Open it on any device to continue here.'), findsOneWidget);
    expect(find.byKey(const ValueKey('magicLinkWaiting')), findsOneWidget);
    expect(find.text('Send another link'), findsOneWidget);
    // The screen polls after poll_interval (2 s) and finds the link unopened; Check now polls at once
    // and signs in.
    await tester.pump(const Duration(milliseconds: 1900));
    expect(login.host.consumed, 3);
    await tester.pump(const Duration(milliseconds: 100));
    await pumpFrames(tester);
    expect(login.host.consumed, 4);
    expect(login.results, isEmpty);
    await tester.tap(find.byKey(const ValueKey('magicLinkPoll')));
    await pumpFrames(tester);
    expect(login.results.single, isA<NativeLoginAuthorized>());
  });

  testWidgets('magic_link: another link before resend_allowed_at is resend_too_soon, localized; the link stays pending', (tester) async {
    final login = await _pump(tester, 'MagicLinkIT.anotherLinkWaitsForTheCooldown', clientId: 'demo-native-magic-link');
    await login.type('username', 'bob');
    await login.tapText('Continue');
    await login.tapKey('switchTo-magic_link');
    await tester.tap(find.byKey(const ValueKey('magicLinkSend')));
    await pumpFrames(tester);
    expect(find.byKey(const ValueKey('magicLinkWaiting')), findsOneWidget);
    // A second send before the poll is due: the recording answers resend_too_soon.
    await tester.tap(find.byKey(const ValueKey('magicLinkSend')));
    await pumpFrames(tester);
    expect(login.host.consumed, 4);
    expect(find.text('Wait a moment before asking for another link.'), findsOneWidget);
    expect(find.text('Wait before requesting another link'), findsNothing);
    expect(find.byKey(const ValueKey('magicLinkWaiting')), findsOneWidget);
    // Leave the screen before the next poll: the recording ends here.
    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(seconds: 5));
  });

  testWidgets('magic_link: the resend countdown; expired stops the polling and offers a new link, in German', (tester) async {
    final login = await _pump(
      tester,
      'MagicLinkIT.pollingBeforeALinkWasSentIsExpired',
      clientId: 'demo-native-magic-link',
      strings: const NativeLoginStringsDe(),
      // The recording polls before any send, which the screen never does: present the offered link as
      // sent, with a cooldown, so the screen's own poll gets the recorded `expired`.
      edit: (t) => magicLinkParams(t, 2)
        ..['sent'] = true
        ..['status'] = 'pending'
        ..['resend_allowed_at'] = DateTime.now().add(const Duration(minutes: 5)).millisecondsSinceEpoch ~/ 1000,
    );
    await login.type('username', 'bob');
    await login.tapText('Weiter');
    expect(find.text('Anmeldelink per E-Mail senden'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('switchTo-magic_link')));
    await pumpFrames(tester);
    expect(find.text('Mit einem Link anmelden'), findsOneWidget);
    expect(find.text('Warten, bis Sie den Link öffnen …'), findsOneWidget);
    expect(find.textContaining('Neuen Link senden in '), findsOneWidget);
    expect(tester.widget<TextButton>(find.byKey(const ValueKey('magicLinkSend'))).onPressed, isNull);
    await tester.pump(const Duration(seconds: 2));
    await pumpFrames(tester);
    expect(login.host.consumed, 3);
    expect(find.text('Der Link ist abgelaufen. Fordern Sie einen neuen an.'), findsOneWidget);
    expect(find.text('Wir können einen Anmeldelink an b***@example.com senden.'), findsOneWidget);
    expect(find.byKey(const ValueKey('magicLinkWaiting')), findsNothing);
    expect(find.widgetWithText(FilledButton, 'Link per E-Mail senden'), findsOneWidget);
    // No link is pending any more: no further poll.
    await tester.pump(const Duration(seconds: 6));
    expect(login.host.consumed, 3);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('German texts for a German locale', (tester) async {
    expect(NativeLoginStrings.forLocale(const Locale('de', 'AT')), isA<NativeLoginStringsDe>());
    expect(NativeLoginStrings.forLocale(const Locale('fr')).runtimeType, NativeLoginStrings);
    expect(const NativeLoginStringsDe().passwordPolicyHints({'length': 8, 'digits': 1}), ['Mindestens 8 Zeichen', 'Mindestens 1 Ziffer']);
    expect(const NativeLoginStrings().passwordPolicyHints({'length': 8, 'upperCase': 2, 'notUsername': true}), [
      'At least 8 characters',
      'At least 2 upper-case letters',
      'Not your username',
    ]);
    await _pump(
      tester,
      'NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri',
      clientId: 'demo-native',
      strings: NativeLoginStrings.forLocale(const Locale('de')),
    );
    expect(find.text('Anmelden'), findsOneWidget);
    expect(find.text('Weiter'), findsOneWidget);
  });

  testWidgets('PushApprovalsView: a wrong number keeps the card, the right one approves', (tester) async {
    final host = TranscriptHostApi(loadTranscript('PushMfaIT.scenarioB_aNativeLoginOffersPushWithNumberMatch'))..skipTo(6);
    late KeycloakNative kc;
    await tester.runAsync(() async {
      kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: 'demo-native', hostApi: host);
    });
    final responded = <String>[];
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: PushApprovalsView(
            push: kc.push,
            onResponded: (a, status) => responded.add(status),
            // The recorded approval expired long ago.
            clock: () => DateTime.utc(2026, 11, 6, 20, 42),
          ))));
    await tester.pumpAndSettle();
    expect(find.text('Sign-in to Demo iOS App'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pushNumber-31')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pushApprovalsMessage')), findsOneWidget);
    expect(find.byKey(const ValueKey('pushNumber-52')), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pushNumber-52')));
    await tester.pumpAndSettle();
    expect(responded, ['approved']);
    expect(find.byKey(const ValueKey('pushNoApprovals')), findsOneWidget);
    expect(host.calls, ['pushRespond:ea41f0c2-df24-435d-a4b9-6be18c2e7085:true:31', 'pushRespond:ea41f0c2-df24-435d-a4b9-6be18c2e7085:true:52']);
  });
}

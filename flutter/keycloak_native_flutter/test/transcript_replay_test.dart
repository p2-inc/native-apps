// Drives the Dart layer through recorded server transcripts (spec/18 §7): the twin of the native
// SDKs' TranscriptReplay suites, one level up. See support/transcript_host.dart for what is compared.
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:keycloak_native_flutter/keycloak_native_flutter.dart';
import 'package:keycloak_native_flutter/src/mapping.dart';
import 'package:keycloak_native_flutter/src/messages.g.dart';

import 'support/transcript_host.dart';

/// The client id and parameters of the transcript's first request, as the test app would set them.
(String, LoginParameters) _initialRequest(Map<String, Object?> transcript, {int exchange = 0}) {
  final form = ((((transcript['exchanges'] as List)[exchange] as Map)['request'] as Map)['form'] as Map).cast<String, String>();
  return (
    form['client_id']!,
    LoginParameters(
      scope: form['scope'],
      deviceName: form['device_name'],
      acrValues: form['acr_values'],
      maxAge: int.tryParse(form['max_age'] ?? ''),
      prompt: form['prompt'],
      accountHint: form['account_hint'],
    ),
  );
}

Future<(KeycloakNative, NativeLoginFlow, TranscriptHostApi)> _begin(String name) async {
  final transcript = loadTranscript(name);
  final host = TranscriptHostApi(transcript);
  final (clientId, parameters) = _initialRequest(transcript);
  final kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: clientId, hostApi: host);
  return (kc, await kc.authentication.startLogin(parameters), host);
}

void main() {
  test('happy path: username, password, TOTP, then tokens', () async {
    final (kc, flow, host) = await _begin('NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri');

    var step = await flow.start() as ChallengesStep;
    final username = step.challenges.single as UsernameChallenge;
    expect(username.allowEmail, isTrue);
    expect(step.context.clientName, isNotNull);

    step = await flow.respond(const ChallengeAnswer.username('alice'), username) as ChallengesStep;
    final password = step.challenges.single as PasswordChallenge;
    expect(password.usernameKnown, isTrue);
    expect(step.context.username, 'alice');
    expect(step.context.displayName, 'Alice Example');

    step = await flow.respond(const ChallengeAnswer.password('secret'), password) as ChallengesStep;
    final totp = step.challenges.single as TotpChallenge;
    expect(totp.digits, 6);
    expect(totp.period, 30);

    final authorized = await flow.respond(const ChallengeAnswer.totp('123456'), totp) as AuthorizedStep;
    final credentials = authorized.credentials;
    expect(credentials.tokenType, 'Bearer');
    expect(credentials.hasRefreshToken, isTrue);
    expect(credentials.idTokenClaims?['preferred_username'], 'alice');
    expect(credentials.isExpired(), isFalse);

    await kc.credentialsManager.store(credentials);
    expect(host.stored, [credentials.handle]);
    await flow.dispose();
    expect(host.flowsDisposed, 1);
  });

  test('a wrong password comes back as a descriptor error, then succeeds', () async {
    final (_, flow, _) = await _begin('NativeAuthIT.wrongPasswordRechallengesWithErrorDescriptorThenSucceeds');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('alice'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('wrong'), step.challenges.single) as ChallengesStep;
    final retried = step.challenges.single as PasswordChallenge;
    expect(retried.error?.code, ChallengeError.invalidCredential);
    expect(retried.retryRemaining, isNotNull);
    step = await flow.respond(const ChallengeAnswer.password('right'), retried) as ChallengesStep;
    expect(step.challenges.single, isA<TotpChallenge>());
  });

  test('alternatives arrive together and either one can be answered', () async {
    final (_, flow, _) = await _begin('NativeAuthIT.q2_alternativesAreOfferedTogetherAndEitherCanBeAnswered');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('alice'), step.challenges.single) as ChallengesStep;
    expect(step.challenges.map((c) => c.type), [ChallengeType.password, ChallengeType.totp]);
    final totp = step.challenges[1] as TotpChallenge;
    expect(totp.credentials.single.label, 'Phone');
    expect(await flow.respond(const ChallengeAnswer.totp('123456'), totp), isA<AuthorizedStep>());
  });

  test('a form authenticator the realm sends to the web becomes RedirectToWebStep', () async {
    final (kc, flow, _) = await _begin('NonNativeExecutionIT.aFormAuthenticatorRedirectsToWebWhenTheRealmSaysSo');
    final step = await flow.start() as RedirectToWebStep;
    expect(step.request.redirectUri, 'demoapp://auth/callback');
    expect(step.request.reason, 'execution:auth-username-password-form');
    expect(step.request.state, isNotNull);
    // The fake's browser is closed by the user.
    await expectLater(
      kc.webFallback.complete(flow),
      throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.webFallbackCancelled)),
    );
  });

  test('declining the terms ends the login with access_denied', () async {
    final (_, flow, _) = await _begin('RequiredActionsIT.hankMustAcceptTheTermsAndDecliningEndsTheLogin');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('hank'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('secret'), step.challenges.single) as ChallengesStep;
    final terms = step.challenges.single as TermsChallenge;
    expect(terms.type.isRequiredAction, isTrue);
    expect(terms.text ?? terms.url?.toString(), isNotNull);
    await expectLater(
      flow.respond(const ChallengeAnswer.terms(accepted: false), terms),
      throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.accessDenied).having((e) => e.statusCode, 'status', 403)),
    );
  });

  // PinIT's recordings on demo-native-pin: pia has a PIN, pete sets one, rita's locks after 3 attempts.
  test('pin: a wrong PIN, then the right one', () async {
    final (_, flow, _) = await _begin('PinIT.piaSignsInWithHerPinAfterAWrongOne');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('pia'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('secret'), step.challenges.single) as ChallengesStep;
    final pin = step.challenges.single as PinChallenge;
    expect(pin.length, 4);
    expect(pin.type.isRequiredAction, isFalse);
    step = await flow.respond(const ChallengeAnswer.pin('0000'), pin) as ChallengesStep;
    final retried = step.challenges.single as PinChallenge;
    expect(retried.error?.code, ChallengeError.invalidCredential);
    expect(retried.retryRemaining, 2);
    expect(retried.isLocked, isFalse);
    expect(await flow.respond(const ChallengeAnswer.pin('2580'), retried), isA<AuthorizedStep>());
  });

  test('pin_setup: missing_credential, pin_mismatch, weak_pin and invalid_format, then the PIN is set', () async {
    final (_, flow, _) = await _begin('PinIT.peteSetsAPinInBand');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('pete'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('secret'), step.challenges.single) as ChallengesStep;
    var setup = step.challenges.single as PinSetupChallenge;
    expect(setup.type.isRequiredAction, isTrue);
    expect(setup.length, 4);
    expect(setup.isWellFormed('2580'), isTrue);
    expect(setup.isWellFormed('258'), isFalse);
    expect(setup.isWellFormed('25a0'), isFalse);
    final errors = <String?>[];
    for (final (pin, confirm) in [('', ''), ('1357', '1358'), ('1111', '1111'), ('12', '12')]) {
      step = await flow.respond(ChallengeAnswer.pinSetup(pin, confirm: confirm), setup) as ChallengesStep;
      setup = step.challenges.single as PinSetupChallenge;
      errors.add(setup.error?.code);
    }
    expect(errors, [ChallengeError.missingCredential, ChallengeError.pinMismatch, ChallengeError.weakPin, ChallengeError.invalidFormat]);
    expect(await flow.respond(const ChallengeAnswer.pinSetup('2580', confirm: '2580'), setup), isA<AuthorizedStep>());
  });

  test('pin: credential_locked marks the challenge locked with no attempts left', () async {
    final (_, flow, _) = await _begin('PinIT.aLockedPinCanOnlyBeCancelled');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('rita'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('secret'), step.challenges.single) as ChallengesStep;
    for (final (pin, remaining) in [('0001', 2), ('0002', 1)]) {
      step = await flow.respond(ChallengeAnswer.pin(pin), step.challenges.single) as ChallengesStep;
      expect((step.challenges.single as PinChallenge).retryRemaining, remaining);
    }
    step = await flow.respond(const ChallengeAnswer.pin('0009'), step.challenges.single) as ChallengesStep;
    final locked = step.challenges.single as PinChallenge;
    expect(locked.isLocked, isTrue);
    expect(locked.error?.code, ChallengeError.credentialLocked);
    expect(locked.retryRemaining, 0);
  });

  // OrganizationIT's recordings on demo-native-org: olga is in Acme and Globex, omar only in Globex,
  // otto in none. The step asks with prompt=select_account; account_hint picks without asking.
  test('organization_select: missing_credential and invalid_organization, then the chosen organization', () async {
    final (_, flow, _) = await _begin('OrganizationIT.olgaPicksAnOrganization');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('olga'), step.challenges.single) as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.password('org-password'), step.challenges.single) as ChallengesStep;
    var select = step.challenges.single as OrganizationSelectChallenge;
    expect(select.type.isRequiredAction, isFalse);
    expect(select.organizations.map((o) => (o.name, o.title)), [('acme', 'Acme Inc.'), ('globex', 'Globex Corporation')]);
    expect(select.activeId, isNull);
    final errors = <String?>[];
    for (final id in ['', 'not-an-organization']) {
      step = await flow.respond(ChallengeAnswer.organizationSelect(id), select) as ChallengesStep;
      select = step.challenges.single as OrganizationSelectChallenge;
      errors.add(select.error?.code);
      expect(select.retryRemaining, isNull);
    }
    expect(errors, [ChallengeError.missingCredential, ChallengeError.invalidOrganization]);
    final globex = select.organizations.singleWhere((o) => o.name == 'globex');
    final authorized = await flow.respond(ChallengeAnswer.organizationSelect(globex.id), select) as AuthorizedStep;
    expect(authorized.credentials.tokenType, isNotEmpty);
  });

  test('organization_select: account_hint signs in to the hinted organization without a challenge', () async {
    final (_, flow, _) = await _begin('OrganizationIT.olgaSignsInToTheHintedOrganizationWithoutBeingAsked');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('olga'), step.challenges.single) as ChallengesStep;
    expect(await flow.respond(const ChallengeAnswer.password('org-password'), step.challenges.single), isA<AuthorizedStep>());
  });

  test('organization_select: a single organization is chosen without asking', () async {
    final (_, flow, _) = await _begin('OrganizationIT.omarHasOneOrganizationAndIsNotAsked');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('omar'), step.challenges.single) as ChallengesStep;
    expect(await flow.respond(const ChallengeAnswer.password('org-password'), step.challenges.single), isA<AuthorizedStep>());
  });

  for (final (name, user, description) in [
    ('aHintOutsideTheUsersOrganizationsEndsTheLogin', 'omar', "account_hint does not name one of the user's organizations"),
    ('ottoHasNoOrganization', 'otto', 'The user is not a member of any organization'),
  ]) {
    test('organization_select: $name ends with access_denied', () async {
      final (_, flow, _) = await _begin('OrganizationIT.$name');
      var step = await flow.start() as ChallengesStep;
      step = await flow.respond(ChallengeAnswer.username(user), step.challenges.single) as ChallengesStep;
      await expectLater(
        flow.respond(const ChallengeAnswer.password('org-password'), step.challenges.single),
        throwsA(
          isA<NativeAuthException>()
              .having((e) => e.code, 'code', NativeAuthErrorCode.accessDenied)
              .having((e) => e.statusCode, 'status', 403)
              .having((e) => e.description, 'description', description),
        ),
      );
    });
  }

  // MagicLinkIT's recordings on demo-native-magic-link: bob's password set also offers magic_link. The
  // default screen polls on poll_interval; here the polls are sent directly. theLinkWorksOnlyOnce is not
  // replayed: it ends at the authorization code, without the token exchange.
  Future<(NativeLoginFlow, MagicLinkChallenge)> bobsSet(String name) async {
    final (_, flow, _) = await _begin('MagicLinkIT.$name');
    var step = await flow.start() as ChallengesStep;
    step = await flow.respond(const ChallengeAnswer.username('bob'), step.challenges.single) as ChallengesStep;
    expect(step.challenges.map((c) => c.type), [ChallengeType.password, ChallengeType.magicLink]);
    final link = step.challenges.last as MagicLinkChallenge;
    expect(link.label, 'Email me a sign-in link');
    expect(link.type.isSupported, isTrue);
    expect(link.type.isRequiredAction, isFalse);
    expect((link.sent, link.isPending, link.emailMasked, link.pollInterval), (false, false, 'b***@example.com', 2));
    expect((link.status, link.expiresAt, link.resendAllowedAt), (null, null, null));
    return (flow, link);
  }

  MagicLinkChallenge magicLinkOf(FlowStep step) => (step as ChallengesStep).challenges.whereType<MagicLinkChallenge>().single;

  test('magic_link: bob sends the link, polls while it is unopened, and is signed in once it was opened', () async {
    final (flow, offered) = await bobsSet('bobSignsInWithTheEmailedLink');
    final pending = magicLinkOf(await flow.respond(const ChallengeAnswer.magicLinkSend(), offered));
    expect((pending.sent, pending.status, pending.isPending, pending.error), (true, 'pending', true, null));
    expect(pending.expiresAt, DateTime.fromMillisecondsSinceEpoch(1796274912000, isUtc: true));
    expect(pending.resendAllowedAt, DateTime.fromMillisecondsSinceEpoch(1796274317000, isUtc: true));
    expect(pending.isExpired(DateTime.fromMillisecondsSinceEpoch(1796274911000, isUtc: true)), isFalse);
    expect(pending.isExpired(DateTime.fromMillisecondsSinceEpoch(1796274912000, isUtc: true)), isTrue);
    final unopened = magicLinkOf(await flow.respond(const ChallengeAnswer.magicLinkPoll(), pending));
    expect(unopened.isPending, isTrue);
    final authorized = await flow.respond(const ChallengeAnswer.magicLinkPoll(), unopened) as AuthorizedStep;
    expect(authorized.credentials.tokenType, isNotEmpty);
  });

  test('magic_link: polling before a link was sent is expired; the set stays', () async {
    final (flow, offered) = await bobsSet('pollingBeforeALinkWasSentIsExpired');
    final expired = magicLinkOf(await flow.respond(const ChallengeAnswer.magicLinkPoll(), offered));
    expect(expired.error?.code, ChallengeError.expired);
    expect((expired.sent, expired.isPending), (false, false));
  });

  test('magic_link: another link before resend_allowed_at is resend_too_soon; the first link stays pending', () async {
    final (flow, offered) = await bobsSet('anotherLinkWaitsForTheCooldown');
    final pending = magicLinkOf(await flow.respond(const ChallengeAnswer.magicLinkSend(), offered));
    expect(pending.isPending, isTrue);
    final tooSoon = magicLinkOf(await flow.respond(const ChallengeAnswer.magicLinkSend(), pending));
    expect(tooSoon.error?.code, ChallengeError.resendTooSoon);
    expect(tooSoon.isPending, isTrue);
    expect(tooSoon.resendAllowedAt, DateTime.fromMillisecondsSinceEpoch(1796274317000, isUtc: true));
  });

  group('claims (essential acr)', () {
    Future<(NativeLoginFlow, TranscriptHostApi)> claimsLogin(String name, LoginParameters parameters) async {
      final host = TranscriptHostApi(loadTranscript(name));
      final kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: 'demo-native-stepup', hostApi: host);
      return (await kc.authentication.startLogin(parameters), host);
    }

    test('an essential acr the flow cannot reach ends with unmet_authentication_requirements', () async {
      final (flow, host) = await claimsLogin(
        'StepUpIT.anEssentialAcrTheFlowCannotReachEndsWithUnmetAuthenticationRequirements',
        LoginParameters(scope: 'openid profile', deviceName: 'NativeAuthIT', claims: LoginParameters.essentialAcrClaims(['2'])),
      );
      var step = await flow.start() as ChallengesStep;
      step = await flow.respond(const ChallengeAnswer.username('bob'), step.challenges.single) as ChallengesStep;
      await expectLater(
        flow.respond(const ChallengeAnswer.password('bob-password'), step.challenges.single),
        throwsA(
          isA<NativeAuthException>()
              .having((e) => e.code, 'code', NativeAuthErrorCode.unmetAuthenticationRequirements)
              .having((e) => e.statusCode, 'status', 403),
        ),
      );
      expect(host.consumed, 3);
    });

    test('an essential acr that maps to no level is invalid_request', () async {
      final (flow, host) = await claimsLogin(
        'StepUpIT.anEssentialAcrThatMapsToNoLevelIsAnInvalidRequest',
        LoginParameters(scope: 'openid profile', claims: LoginParameters.essentialAcrClaims(['gold'])),
      );
      await expectLater(flow.start(), throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.invalidRequest)));
      expect(host.consumed, 1);
    });

    test('claims in additionalParameters alone is still sent as is', () async {
      final (flow, host) = await claimsLogin(
        'StepUpIT.anEssentialAcrThatMapsToNoLevelIsAnInvalidRequest',
        const LoginParameters(
          scope: 'openid profile',
          additionalParameters: {'claims': '{"id_token":{"acr":{"essential":true,"values":["gold"]}}}'},
        ),
      );
      await expectLater(flow.start(), throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.invalidRequest)));
      expect(host.consumed, 1);
    });

    test('claims next to an additionalParameters claims is invalid_parameter', () async {
      await expectLater(
        claimsLogin(
          'StepUpIT.anEssentialAcrThatMapsToNoLevelIsAnInvalidRequest',
          LoginParameters(claims: LoginParameters.essentialAcrClaims(['2']), additionalParameters: const {'claims': '{}'}),
        ),
        throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.invalidParameter)),
      );
    });

    test('claims longer than 4096 characters is invalid_parameter', () async {
      await expectLater(
        claimsLogin(
          'StepUpIT.anEssentialAcrThatMapsToNoLevelIsAnInvalidRequest',
          LoginParameters(
            claims: {
              'userinfo': {'x': 'a' * LoginParameters.claimsMaxLength},
            },
          ),
        ),
        throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.invalidParameter)),
      );
    });

    test('serializes compactly, allows exactly 4096 characters and refuses non-JSON values', () {
      expect(
        LoginParameters.serializeClaims(LoginParameters.essentialAcrClaims(['2', 'gold'])),
        '{"id_token":{"acr":{"essential":true,"values":["2","gold"]}}}',
      );
      Map<String, Object?> padding(int n) => {'p': 'a' * (n - '{"p":""}'.length)};
      expect(LoginParameters.serializeClaims(padding(LoginParameters.claimsMaxLength)).length, LoginParameters.claimsMaxLength);
      final invalid = throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.invalidParameter));
      expect(() => LoginParameters.serializeClaims(padding(LoginParameters.claimsMaxLength + 1)), invalid);
      expect(() => LoginParameters.serializeClaims({'x': Object()}), invalid);
      expect(() => LoginParameters.essentialAcrClaims([]), invalid);
    });
  });

  test('a request the native SDK would not send fails the replay', () async {
    final (_, flow, _) = await _begin('NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri');
    final step = await flow.start() as ChallengesStep;
    // The transcript answered with "alice".
    await expectLater(flow.respond(const ChallengeAnswer.username('bob'), step.challenges.single), throwsA(isA<TranscriptMismatch>()));
  });

  test('NativeLoginController drives username, password and TOTP to Authorized', () async {
    final (kc, flow, _) = await _begin('NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri');
    final results = <NativeLoginResult>[];
    final controller = NativeLoginController(kc: kc, flow: flow, onResult: results.add)..start();
    Future<NativeLoginChallenges> settled() async {
      while (controller.isSubmitting) {
        await Future<void>.delayed(Duration.zero);
      }
      return controller.phase as NativeLoginChallenges;
    }

    var phase = await settled();
    controller.submit(const ChallengeAnswer.username('alice'), phase.selected);
    phase = await settled();
    expect(phase.selected, isA<PasswordChallenge>());
    controller.submit(const ChallengeAnswer.password('secret'), phase.selected);
    phase = await settled();
    controller.submit(const ChallengeAnswer.totp('123456'), phase.selected);
    while (results.isEmpty) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(results.single, isA<NativeLoginAuthorized>());
    expect(controller.phase, isA<NativeLoginFinished>());
  });

  // Every descriptor the server has ever been recorded sending maps to a typed Dart challenge, and
  // every typed getter reads it without throwing. A new challenge type or a params shape the Dart
  // model cannot read fails here.
  test('every recorded challenge descriptor maps to its typed class', () {
    final seen = <String>{};
    for (final file in allTranscripts()) {
      final transcript = (jsonDecode(file.readAsStringSync()) as Map).cast<String, Object?>();
      for (final exchange in transcript['exchanges'] as List) {
        // The push device API's /login/pending lists ba-itsys challenges, not descriptors.
        if (!(((exchange as Map)['request'] as Map)['path'] as String).endsWith('/native-auth/challenge')) continue;
        final json = (exchange['response'] as Map)['json'];
        if (json is! Map || json['challenges'] is! List) continue;
        for (final descriptor in json['challenges'] as List) {
          final d = (descriptor as Map).cast<String, Object?>();
          final challenge = challengeFromMessage(
            ChallengeMessage(
              id: d['id'] as String,
              type: d['type'] as String,
              required: d['required'] as bool? ?? true,
              skippable: d['skippable'] as bool? ?? false,
              paramsJson: jsonEncode(d['params'] ?? const {}),
            ),
          );
          seen.add(challenge.type.wire);
          expect(challenge, isNot(isA<UnknownChallenge>()), reason: '${file.path}: ${d['type']}');
          _readEveryGetter(challenge);
        }
      }
    }
    expect(
      seen,
      containsAll(['username', 'password', 'totp', 'otp', 'passkey', 'push', 'recovery_code', 'update_password', 'verify_email', 'terms', 'magic_link', 'captcha']),
    );
  });
}

void _readEveryGetter(Challenge challenge) {
  switch (challenge) {
    case UsernameChallenge c:
      [c.allowEmail, c.hint];
    case PasswordChallenge c:
      c.usernameKnown;
    case TotpChallenge c:
      [c.digits, c.period, c.algorithm, c.credentials];
    case OtpChallenge c:
      [c.channel, c.destinationMasked, c.digits, c.ttl, c.sent, c.resendAllowedAt];
      expect(c.channel, anyOf('email', 'sms'));
    case PasskeyChallenge c:
      [c.rpId, c.userVerification, c.discoverable];
      expect(c.rpId, isNotNull);
    case PasskeyRegistrationChallenge c:
      [c.rpId, c.rpName, c.userName, c.userDisplayName];
      expect(c.userName, isNotNull);
    case PushChallenge c:
      [c.sent, c.expiresAt, c.pollInterval, c.status, c.userVerificationNumber, c.devices, c.resendAllowedAt, c.isPending];
    case PushEnrollmentChallenge c:
      [c.expiresIn, c.userId];
    case RecoveryCodeChallenge c:
      [c.remaining, c.warningThreshold, c.shouldWarn];
    case UpdatePasswordChallenge c:
      [c.username, c.policy, c.minimumLength, c.maximumLength];
    case VerifyEmailChallenge c:
      [c.emailMasked, c.digits, c.ttl, c.sent, c.resendAllowedAt];
    case TermsChallenge c:
      [c.text, c.url, c.version];
    case PinChallenge c:
      [c.length, c.isLocked];
    case PinSetupChallenge c:
      [c.length, c.isWellFormed('0000')];
    case OrganizationSelectChallenge c:
      [c.activeId, for (final o in c.organizations) (o.id, o.name, o.displayName, o.title)];
      expect(c.organizations, isNotEmpty);
    case MagicLinkChallenge c:
      [c.sent, c.status, c.emailMasked, c.pollInterval, c.expiresAt, c.resendAllowedAt, c.isPending, c.isExpired()];
      expect(c.emailMasked, isNotNull);
    case RegistrationChallenge c:
      [c.passwordPolicy, c.emailAsUsername, c.fieldErrors];
      for (final a in c.attributes) {
        [a.name, a.displayName, a.required, a.multivalued, a.group, a.defaultValue, a.inputType, a.options, a.validators, a.annotations];
      }
      expect(c.attributes.map((a) => a.name), contains('email'));
    case CaptchaChallenge c:
      [c.vendor, c.algorithm, c.challenge, c.salt, c.maxNumber, c.signature];
      expect(c.salt, endsWith('&'));
      // Every recorded puzzle is one the native SDKs solve.
      expect(c.isSolvable, isTrue);
      expect(c.type.isSupported, isTrue);
    case UnknownChallenge():
      break;
  }
}

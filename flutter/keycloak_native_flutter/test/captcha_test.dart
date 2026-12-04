// The captcha extension (spec/03 §4.22): CaptchaIT's recordings on client `demo-native-captcha`.
// `flow.solveCaptcha` runs the native SDKs' solver through `respondWithCaptcha`; the transcript host
// solves the puzzle for real with package:crypto, so the payload it sends must equal the recorded one
// byte for byte. The recordings' deliberately wrong payloads (a wrong number, a tampered salt, a
// solution from another login) are sent as `ChallengeAnswer.captcha` with the recorded value.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:keycloak_native_flutter/keycloak_native_flutter.dart';
import 'package:keycloak_native_flutter/src/mapping.dart';
import 'package:keycloak_native_flutter/src/messages.g.dart';

import 'support/transcript_host.dart';

const _client = 'demo-native-captcha';
const _parameters = LoginParameters(scope: 'openid profile', deviceName: 'NativeAuthIT');

typedef _Replay = ({KeycloakNative kc, TranscriptHostApi host, Map<String, Object?> transcript});

Future<_Replay> _replay(String name, {void Function(Map<String, Object?> transcript)? edit}) async {
  final transcript = loadTranscript('CaptchaIT.$name');
  edit?.call(transcript);
  final host = TranscriptHostApi(transcript);
  final kc = await KeycloakNative.configure(issuer: Uri.parse('http://localhost/realms/demo'), clientId: _client, hostApi: host);
  return (kc: kc, host: host, transcript: transcript);
}

List<Map<String, Object?>> _exchanges(Map<String, Object?> transcript) => [for (final e in transcript['exchanges'] as List) (e as Map).cast<String, Object?>()];

Map<String, Object?> _exchange(Map<String, Object?> transcript, int seq) => _exchanges(transcript).firstWhere((e) => e['seq'] == seq);

/// The payload the recording sent at exchange [seq].
String _recordedPayload(Map<String, Object?> transcript, int seq) => ((_exchange(transcript, seq)['request'] as Map)['form'] as Map)['payload'] as String;

/// The captcha descriptor the recording's exchange [seq] answered with.
Map<String, Object?> _recordedCaptcha(Map<String, Object?> transcript, int seq) =>
    ((((_exchange(transcript, seq)['response'] as Map)['json'] as Map)['challenges'] as List).first as Map).cast<String, Object?>();

/// Replaces the response of exchange [seq] with an error the server ends the flow with.
void Function(Map<String, Object?>) _failing(int seq, int status, String error) => (transcript) {
  _exchange(transcript, seq)['response'] = {
    'status': status,
    'json': {'error': error, 'error_description': 'limit'},
  };
};

List<Challenge> _challenges(FlowStep step) => (step as ChallengesStep).challenges;

CaptchaChallenge _captcha(FlowStep step) => _challenges(step).single as CaptchaChallenge;

void main() {
  group('captcha replay (flow API)', () {
    test('cora solves the puzzle natively and signs in', () async {
      final r = await _replay('coraSolvesThePuzzleAndSignsIn');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      expect(puzzle.type.isSupported, isTrue);
      expect([puzzle.vendor, puzzle.algorithm, puzzle.isSolvable], ['altcha', 'SHA-512', isTrue]);
      final username = _challenges(await flow.solveCaptcha(puzzle)).single;
      expect(username, isA<UsernameChallenge>());
      expect(r.host.calls, ['respondWithCaptcha']);
      final password = _challenges(await flow.respond(const ChallengeAnswer.username('cora'), username)).single;
      final done = await flow.respond(const ChallengeAnswer.password('secret'), password);
      expect(done, isA<AuthorizedStep>());
      expect(r.host.consumed, 5);
    });

    test('a wrong number is refused with a fresh puzzle, which is solved', () async {
      final r = await _replay('aWrongNumberIsRefusedWithAFreshPuzzle');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final first = _captcha(await flow.start());
      final fresh = _captcha(await flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 2)), first));
      expect(fresh.error?.code, ChallengeError.invalidCaptcha);
      expect(fresh.challenge, isNot(first.challenge));
      expect(fresh.id, first.id);
      expect(_challenges(await flow.solveCaptcha(fresh)).single, isA<UsernameChallenge>());
      expect(r.host.consumed, 3);
    });

    test('a tampered salt is refused', () async {
      final r = await _replay('aTamperedSaltIsRefused');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final first = _captcha(await flow.start());
      // The tampered payload is the honest solution with another salt.
      final payload = _recordedPayload(r.transcript, 2);
      final decoded = jsonDecode(utf8.decode(base64.decode(payload))) as Map;
      expect(decoded['salt'], isNot(first.salt));
      final refused = _captcha(await flow.respond(ChallengeAnswer.captcha(payload), first));
      expect(refused.error?.code, ChallengeError.invalidCaptcha);
    });

    test('a solution from another login is refused there and still works in its own', () async {
      final r = await _replay('aSolutionFromAnotherLoginIsRefused');
      final first = await r.kc.authentication.startLogin(_parameters);
      final firstPuzzle = _captcha(await first.start());
      final other = await r.kc.authentication.startLogin(_parameters);
      final otherPuzzle = _captcha(await other.start());
      final solution = solveAltcha(firstPuzzle.params);
      expect(solution, _recordedPayload(r.transcript, 3));
      final refused = _captcha(await other.respond(ChallengeAnswer.captcha(solution), otherPuzzle));
      expect(refused.error?.code, ChallengeError.invalidCaptcha);
      expect(_challenges(await first.solveCaptcha(firstPuzzle)).single, isA<UsernameChallenge>());
      expect(r.host.consumed, 4);
    });

    test('a solution works only once', () async {
      final r = await _replay('aSolutionWorksOnlyOnce');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      // The recording used it up against another action first: it comes back refused.
      final refused = _captcha(await flow.solveCaptcha(puzzle));
      expect(refused.error?.code, ChallengeError.invalidCaptcha);
      final again = _captcha(await flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 3)), refused));
      expect(again.error?.code, ChallengeError.invalidCaptcha);
    });

    test('an empty answer is missing_credential, with a fresh puzzle', () async {
      final r = await _replay('anEmptyAnswerIsMissing');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      final missing = _captcha(await flow.respond(ChallengeAnswer.captcha(''), puzzle));
      expect(missing.error?.code, ChallengeError.missingCredential);
      expect(missing.isSolvable, isTrue);
    });

    test('one login gets three puzzles; the third refusal ends the flow with access_denied', () async {
      final r = await _replay('oneLoginGetsThreePuzzles');
      final flow = await r.kc.authentication.startLogin(_parameters);
      var puzzle = _captcha(await flow.start());
      puzzle = _captcha(await flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 2)), puzzle));
      puzzle = _captcha(await flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 3)), puzzle));
      await expectLater(
        flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 4)), puzzle),
        throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.accessDenied)),
      );
    });

    test('monitor mode lets a failed puzzle through', () async {
      final r = await _replay('monitorModeLetsAFailedPuzzleThroughWithAFlag');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      final next = _challenges(await flow.respond(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 2)), puzzle)).single;
      expect(next, isA<UsernameChallenge>());
    });

    test('the metadata advertises captcha, and every advertised type is supported but registration', () async {
      final transcript = loadTranscript('CaptchaIT.metadataAdvertisesCaptcha');
      final metadata = (_exchanges(transcript).single['response'] as Map)['json'] as Map;
      final types = (metadata['challenge_types_supported'] as List).cast<String>();
      expect(types, contains('captcha'));
      for (final wire in types) {
        expect(ChallengeType.fromWire(wire).isSupported, wire != 'registration', reason: wire);
      }
    });

    test('slow_down and server_error end the flow with their codes', () async {
      for (final (status, code) in [(429, NativeAuthErrorCode.slowDown), (500, NativeAuthErrorCode.serverError)]) {
        final r = await _replay('coraSolvesThePuzzleAndSignsIn', edit: _failing(2, status, code));
        final flow = await r.kc.authentication.startLogin(_parameters);
        final puzzle = _captcha(await flow.start());
        await expectLater(
          flow.solveCaptcha(puzzle),
          throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', code).having((e) => e.statusCode, 'statusCode', status)),
        );
      }
    });

    test('a vendor or puzzle this version cannot solve is captcha_failed, with nothing sent', () async {
      final r = await _replay('coraSolvesThePuzzleAndSignsIn');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      final otherVendor = challengeFromMessage(
        ChallengeMessage(id: puzzle.id, type: 'captcha', required: true, skippable: false, paramsJson: '{"vendor":"hcaptcha","sitekey":"k"}'),
      ) as CaptchaChallenge;
      expect(otherVendor.isSolvable, isFalse);
      await expectLater(
        flow.solveCaptcha(otherVendor),
        throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.captchaFailed)),
      );
      expect(r.host.calls, isEmpty);
      expect(r.host.consumed, 1);
    });

    test('cancelCaptcha stops the native search; nothing is sent and the set stays', () async {
      final r = await _replay('coraSolvesThePuzzleAndSignsIn');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      final gate = r.host.captchaGate = Completer<void>();
      final solving = flow.solveCaptcha(puzzle);
      await flow.cancelCaptcha();
      gate.complete();
      await expectLater(solving, throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.flowState)));
      expect(r.host.cancelledCaptchas, ['flow:1']);
      expect(r.host.consumed, 1);
      expect(flow.pendingChallenges.single.id, puzzle.id);

      // Cancelling once the solve settled stops nothing.
      r.host.captchaGate = null;
      expect(_challenges(await flow.solveCaptcha(puzzle)).single, isA<UsernameChallenge>());
      await flow.cancelCaptcha();
      expect(r.host.cancelledCaptchas, ['flow:1']);
    });

    test('a new solve stops the running one; cancel stops it too', () async {
      final r = await _replay('coraSolvesThePuzzleAndSignsIn');
      final flow = await r.kc.authentication.startLogin(_parameters);
      final puzzle = _captcha(await flow.start());
      final gate = r.host.captchaGate = Completer<void>();
      final first = flow.solveCaptcha(puzzle);
      final second = flow.solveCaptcha(puzzle);
      await pumpEventQueue();
      expect(r.host.cancelledCaptchas, ['flow:1']);
      gate.complete();
      await expectLater(first, throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.flowState)));
      expect(_challenges(await second).single, isA<UsernameChallenge>());

      final r2 = await _replay('coraSolvesThePuzzleAndSignsIn');
      final flow2 = await r2.kc.authentication.startLogin(_parameters);
      final puzzle2 = _captcha(await flow2.start());
      final gate2 = r2.host.captchaGate = Completer<void>();
      final solving = flow2.solveCaptcha(puzzle2);
      await flow2.cancel();
      gate2.complete();
      await expectLater(solving, throwsA(isA<NativeAuthException>().having((e) => e.code, 'code', NativeAuthErrorCode.flowState)));
      expect(r2.host.cancelledCaptchas, ['flow:1']);
    });
  });

  group('captcha (NativeLoginController)', () {
    Future<(NativeLoginController, _Replay, List<NativeLoginResult>)> controllerFor(
      String name, {
      void Function(Map<String, Object?> transcript)? edit,
    }) async {
      final r = await _replay(name, edit: edit);
      final flow = await r.kc.authentication.startLogin(_parameters);
      final results = <NativeLoginResult>[];
      final controller = NativeLoginController(kc: r.kc, flow: flow, onResult: results.add, offerToSavePassword: false)..start();
      while (controller.phase is NativeLoginStarting) {
        await Future<void>.delayed(Duration.zero);
      }
      return (controller, r, results);
    }

    Challenge shown(NativeLoginController c) => (c.phase as NativeLoginChallenges).selected;

    test('solves with isVerifying on meanwhile, then shows the username step', () async {
      final (c, _, results) = await controllerFor('coraSolvesThePuzzleAndSignsIn');
      final seen = <bool>[];
      c.addListener(() => seen.add(c.isVerifying));
      await c.solveCaptcha(shown(c) as CaptchaChallenge);
      expect(seen, contains(true));
      expect(c.isVerifying, isFalse);
      expect(shown(c), isA<UsernameChallenge>());
      expect(results, isEmpty);
    });

    test('a refused answer comes back with a fresh puzzle, which is solved again', () async {
      final (c, r, _) = await controllerFor('aWrongNumberIsRefusedWithAFreshPuzzle');
      c.submit(ChallengeAnswer.captcha(_recordedPayload(r.transcript, 2)), shown(c));
      while (c.isSubmitting) {
        await Future<void>.delayed(Duration.zero);
      }
      final fresh = shown(c) as CaptchaChallenge;
      expect(fresh.error?.code, ChallengeError.invalidCaptcha);
      await c.solveCaptcha(fresh);
      expect(shown(c), isA<UsernameChallenge>());
    });

    test('access_denied (the per-login cap), slow_down and server_error end the flow', () async {
      for (final (status, code) in [(403, NativeAuthErrorCode.accessDenied), (429, NativeAuthErrorCode.slowDown), (500, NativeAuthErrorCode.serverError)]) {
        final (c, _, results) = await controllerFor('coraSolvesThePuzzleAndSignsIn', edit: _failing(2, status, code));
        await c.solveCaptcha(shown(c) as CaptchaChallenge);
        expect((results.single as NativeLoginFailed).error.code, code);
        expect(c.phase, isA<NativeLoginFinished>());
        expect(c.isVerifying, isFalse);
      }
    });

    test('captcha_failed stays on the screen with a message', () async {
      final (c, _, results) = await controllerFor('coraSolvesThePuzzleAndSignsIn', edit: _unsolvable);
      await c.solveCaptcha(shown(c) as CaptchaChallenge);
      expect(c.message, isNotNull);
      expect(shown(c), isA<CaptchaChallenge>());
      expect(results, isEmpty);
    });

    test('cancelCaptcha ends the solve without an error; the set stays', () async {
      final (c, r, results) = await controllerFor('coraSolvesThePuzzleAndSignsIn');
      final gate = r.host.captchaGate = Completer<void>();
      final solving = c.solveCaptcha(shown(c) as CaptchaChallenge);
      await pumpEventQueue();
      expect(c.isVerifying, isTrue);
      c.cancelCaptcha();
      gate.complete();
      await solving;
      expect(r.host.cancelledCaptchas, ['flow:1']);
      expect([c.isVerifying, c.message, results], [false, null, isEmpty]);
      expect(shown(c), isA<CaptchaChallenge>());
      expect(r.host.consumed, 1);
    });
  });

  group('CaptchaScreen', () {
    Future<(TranscriptHostApi, List<NativeLoginResult>)> pumpView(
      WidgetTester tester,
      String name, {
      void Function(Map<String, Object?> transcript)? edit,
      NativeLoginStrings? strings,
      Completer<void>? gate,
      bool settle = true,
    }) async {
      late _Replay r;
      late NativeLoginFlow flow;
      await tester.runAsync(() async {
        r = await _replay(name, edit: edit);
        flow = await r.kc.authentication.startLogin(_parameters);
      });
      r.host.captchaGate = gate;
      final results = <NativeLoginResult>[];
      await tester.binding.setSurfaceSize(const Size(800, 1400));
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: NativeLoginView(kc: r.kc, flow: flow, onResult: results.add, offerToSavePassword: false, strings: strings)),
        ),
      );
      if (settle) {
        await tester.pumpAndSettle();
      } else {
        for (var i = 0; i < 5; i++) {
          await tester.pump();
        }
      }
      return (r.host, results);
    }

    testWidgets('solves on mount, then cora signs in', (tester) async {
      final (host, results) = await pumpView(tester, 'coraSolvesThePuzzleAndSignsIn');
      expect(host.calls, ['respondWithCaptcha']);
      await tester.enterText(find.byKey(const ValueKey('username')), 'cora');
      await tester.pump();
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const ValueKey('password')), 'secret');
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
      for (var i = 0; i < 5; i++) {
        await tester.pump();
      }
      expect(results.single, isA<NativeLoginAuthorized>());
    });

    testWidgets('solves the fresh puzzle after a refused answer again', (tester) async {
      // The recording's wrong number becomes the honest solution, which the server refused as used.
      final (host, _) = await pumpView(
        tester,
        'aWrongNumberIsRefusedWithAFreshPuzzle',
        edit: (t) => ((_exchange(t, 2)['request'] as Map)['form'] as Map)['payload'] = solveAltcha(
          (_recordedCaptcha(t, 1)['params'] as Map).cast<String, Object?>(),
        ),
      );
      expect(host.calls, ['respondWithCaptcha', 'respondWithCaptcha']);
      expect(find.byKey(const ValueKey('username')), findsOneWidget);
    });

    testWidgets('shows Verifying while solving and stops the search when it goes away', (tester) async {
      final gate = Completer<void>();
      final (host, results) = await pumpView(tester, 'coraSolvesThePuzzleAndSignsIn', gate: gate, settle: false);
      expect(find.text('Security check'), findsOneWidget);
      expect(find.text('Verifying you’re not a bot…'), findsOneWidget);
      expect(host.calls, ['respondWithCaptcha']);
      await tester.pumpWidget(const SizedBox());
      expect(host.cancelledCaptchas, ['flow:1']);
      gate.complete();
      await tester.pump();
      expect(results, isEmpty);
      expect(host.consumed, 1);
    });

    for (final (status, code) in [(403, NativeAuthErrorCode.accessDenied), (429, NativeAuthErrorCode.slowDown), (500, NativeAuthErrorCode.serverError)]) {
      testWidgets('$code ends the flow', (tester) async {
        final (_, results) = await pumpView(tester, 'coraSolvesThePuzzleAndSignsIn', edit: _failing(2, status, code), settle: false);
        expect((results.single as NativeLoginFailed).error.code, code);
      });
    }

    testWidgets('captcha_failed offers Try again, which solves again', (tester) async {
      final (host, results) = await pumpView(tester, 'coraSolvesThePuzzleAndSignsIn', edit: _unsolvable);
      expect(find.byKey(const ValueKey('captchaRetry')), findsOneWidget);
      expect(find.text('The captcha puzzle has no solution'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('captchaRetry')));
      await tester.pumpAndSettle();
      expect(host.calls, ['respondWithCaptcha', 'respondWithCaptcha']);
      expect(find.byKey(const ValueKey('captchaRetry')), findsOneWidget);
      expect(results, isEmpty);
    });

    testWidgets('German strings, and the localized error of an expired puzzle', (tester) async {
      final gate = Completer<void>();
      await pumpView(
        tester,
        'coraSolvesThePuzzleAndSignsIn',
        strings: const NativeLoginStringsDe(),
        gate: gate,
        settle: false,
        edit: (t) => _recordedCaptcha(t, 1)['error'] = {'code': 'expired', 'message': 'Expired'},
      );
      expect(find.text('Sicherheitsprüfung'), findsOneWidget);
      expect(find.text('Wir prüfen, dass Sie kein Bot sind …'), findsOneWidget);
      expect(find.text('Die Prüfung ist abgelaufen. Neuer Versuch …'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      gate.complete();
      await tester.pump();
    });

    testWidgets('German Try again and the refused-answer text', (tester) async {
      await pumpView(
        tester,
        'coraSolvesThePuzzleAndSignsIn',
        strings: const NativeLoginStringsDe(),
        edit: (t) {
          _unsolvable(t);
          _recordedCaptcha(t, 1)['error'] = {'code': 'invalid_captcha', 'message': 'Invalid'};
        },
      );
      expect(find.text('Erneut versuchen'), findsOneWidget);
      expect(find.text('Die Prüfung ist fehlgeschlagen. Neuer Versuch …'), findsOneWidget);
    });

    testWidgets('a vendor this version cannot solve asks to update the app', (tester) async {
      final (host, _) = await pumpView(
        tester,
        'coraSolvesThePuzzleAndSignsIn',
        edit: (t) => _recordedCaptcha(t, 1)['params'] = {'vendor': 'hcaptcha', 'sitekey': 'k'},
      );
      expect(find.text('Update required'), findsOneWidget);
      expect(host.calls, isEmpty);
    });
  });
}

/// A puzzle whose challenge no number in range matches: the native solver fails with captcha_failed.
void _unsolvable(Map<String, Object?> transcript) {
  final params = (_recordedCaptcha(transcript, 1)['params'] as Map).cast<String, Object?>();
  params['challenge'] = 'ab' * 64;
}

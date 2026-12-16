import 'dart:convert';

import 'answers.dart';
import 'challenges.dart';
import 'credentials.dart';
import 'errors.dart';
import 'mapping.dart';
import 'messages.g.dart';
import 'push.dart';

/// Parameters of the initial request (spec/03 §2.1).
final class LoginParameters {
  const LoginParameters({
    this.scope = 'openid',
    this.acrValues,
    this.claims,
    this.loginHint,
    this.accountHint,
    this.prompt,
    this.maxAge,
    this.nonce,
    this.uiLocales,
    this.deviceName,
    this.deviceId,
    this.kcAction,
    this.additionalParameters = const {},
    this.continuationParameters = const {},
  });

  final String? scope;
  final String? acrValues;

  /// The OIDC `claims` request parameter (spec/03 §2.1), a JSON object the plugin serializes. An
  /// essential `id_token.acr` forces that level, and a login that cannot reach it fails with
  /// `unmet_authentication_requirements` (§3.5). [essentialAcrClaims] builds that case. A value longer
  /// than 4096 characters once serialized, or one next to a `claims` entry in [additionalParameters],
  /// is `invalid_parameter` when the flow is created.
  final Map<String, Object?>? claims;
  final String? loginHint;

  /// The organization to sign in to, with the organizations extension (spec/03 §2.1, §4.20,
  /// `account_hint`): its id, or its name when the server's step matches by name. Sent on the initial
  /// request only; the hinted organization becomes the active one without a challenge, and a hint
  /// outside the user's organizations ends the login with `access_denied`.
  final String? accountHint;
  final String? prompt;
  final int? maxAge;
  final String? nonce;
  final String? uiLocales;

  /// Free-text device label shown in events and push prompts.
  final String? deviceName;

  /// Stable app-generated UUID; the SDK does not generate one.
  final String? deviceId;

  /// Application-initiated action (spec/21, `kc_action`): the alias of a required action to run once
  /// the user is authenticated, e.g. `UPDATE_PASSWORD`. Usually set through
  /// `Authentication.requiredAction`; the outcome is `AuthorizedStep.kcActionStatus`.
  final String? kcAction;

  /// Extra fields of the initial request (spec/03 §2.3); use the reserved `x_` prefix.
  final Map<String, String> additionalParameters;

  /// Extra fields appended to every continuation request of the flow.
  final Map<String, String> continuationParameters;

  /// The longest `claims` value the server accepts (spec/03 §2.1), in UTF-16 code units.
  static const claimsMaxLength = 4096;

  /// `{"id_token":{"acr":{"essential":true,"values":[...]}}}` for [claims]: the login must reach one of
  /// [values] or fail with `unmet_authentication_requirements` (spec/03 §2.1, §3.5).
  static Map<String, Object?> essentialAcrClaims(List<String> values) {
    if (values.isEmpty) {
      throw const NativeAuthException(NativeAuthErrorCode.invalidParameter, description: 'An essential acr needs at least one value');
    }
    return {
      'id_token': {
        'acr': {'essential': true, 'values': List<String>.of(values)},
      },
    };
  }

  /// [claims] as the form value: compact JSON of at most [claimsMaxLength] characters.
  static String serializeClaims(Map<String, Object?> claims) {
    final String value;
    try {
      value = jsonEncode(claims);
    } on JsonUnsupportedObjectError {
      throw const NativeAuthException(NativeAuthErrorCode.invalidParameter, description: 'claims must be JSON');
    }
    if (value.length > claimsMaxLength) {
      throw NativeAuthException(
        NativeAuthErrorCode.invalidParameter,
        description: 'claims is ${value.length} characters, longer than $claimsMaxLength',
      );
    }
    return value;
  }
}

/// What the flow hands back after `start()` / `respond(...)` (spec/05 §2.1).
sealed class FlowStep {
  const FlowStep();
}

/// More input is needed: the challenge set in flow order plus context. Show one challenge, offer
/// the others as alternatives ("Try another way").
final class ChallengesStep extends FlowStep {
  const ChallengesStep(this.challenges, this.context);

  final List<Challenge> challenges;
  final FlowContext context;

  /// The challenges the native SDKs can answer, in server order.
  List<Challenge> get supportedChallenges => challenges.where((c) => c.type.isSupported).toList();
}

/// The code was issued and exchanged. Store the credentials with `CredentialsManager.store`.
final class AuthorizedStep extends FlowStep {
  const AuthorizedStep(this.credentials, {this.kcActionStatus});

  final Credentials credentials;

  /// Outcome of `LoginParameters.kcAction` (spec/21); `null` without `kc_action`.
  final KcActionStatus? kcActionStatus;
}

/// Outcome of an application-initiated action (spec/21, `kc_action_status`).
final class KcActionStatus {
  const KcActionStatus._(this.wire);

  /// Parses the server's value; an unknown one is kept as is.
  factory KcActionStatus.fromWire(String wire) => switch (wire) {
    'success' => success,
    'cancelled' => cancelled,
    'error' => error,
    _ => KcActionStatus._(wire),
  };

  /// The action completed.
  static const success = KcActionStatus._('success');

  /// The user declined it (`action=skip`).
  static const cancelled = KcActionStatus._('cancelled');

  /// The server could not run it: unknown alias, disabled, or not allowed to be started by the app.
  static const error = KcActionStatus._('error');

  final String wire;

  @override
  bool operator ==(Object other) => other is KcActionStatus && other.wire == wire;

  @override
  int get hashCode => wire.hashCode;

  @override
  String toString() => 'KcActionStatus($wire)';
}

/// The server cannot finish natively (spec/03 §3.4): complete it with `KeycloakNative.webFallback`.
final class RedirectToWebStep extends FlowStep {
  const RedirectToWebStep(this.request);

  final RedirectToWebRequest request;
}

/// One login or step-up, driven by the native SDK's state machine: `start()`, then `respond` to
/// one challenge of each `ChallengesStep` until `AuthorizedStep` or `RedirectToWebStep`. Serialize
/// calls: a second `respond` while one is in flight answers a set that is about to be replaced.
/// Call [dispose] when the flow is no longer needed.
final class NativeLoginFlow {
  NativeLoginFlow.internal(this._api, this.handle, {required this.isStepUp});

  final KeycloakNativeHostApi _api;

  /// The native flow's handle.
  final String handle;
  final bool isStepUp;

  List<Challenge> _pending = const [];
  bool _disposed = false;
  KcActionStatus? _kcActionStatus;

  /// Outcome of `LoginParameters.kcAction` once the flow is authorized (spec/21), also after the
  /// browser fallback; `null` without `kc_action`.
  KcActionStatus? get kcActionStatus => _kcActionStatus;

  /// `WebFallback.complete` finished the login in the browser.
  void browserCompleted(String? kcActionStatus) =>
      _kcActionStatus = kcActionStatus == null ? null : KcActionStatus.fromWire(kcActionStatus);

  /// The challenges of the last `ChallengesStep`.
  List<Challenge> get pendingChallenges => _pending;

  Future<FlowStep> start() => _step(() => _api.start(handle));

  /// Answers [challenge], which must be in [pendingChallenges]. [additionalFields] are sent with
  /// this request only (spec/03 §2.3).
  Future<FlowStep> respond(ChallengeAnswer answer, Challenge challenge, {Map<String, String> additionalFields = const {}}) {
    if (answer.challengeType != challenge.type) {
      throw NativeAuthException(
        NativeAuthErrorCode.unsupportedChallenge,
        description: 'A ${answer.challengeType} answer cannot be sent for a ${challenge.type} challenge',
      );
    }
    return _step(() => _api.respond(handle, challenge.id, challenge.type.wire, answerToMessage(answer), additionalFields));
  }

  /// Runs the platform passkey sheet for a `passkey` challenge and answers it natively (spec/03
  /// §4.3). Cancelling is `passkey_cancelled`; the challenge set stays.
  Future<FlowStep> usePasskey(PasskeyChallenge challenge, {bool preferImmediatelyAvailableCredentials = false}) =>
      _step(() => _api.usePasskey(handle, challenge.id, preferImmediatelyAvailableCredentials));

  /// Creates a passkey for a `passkey_registration` challenge and answers it natively (spec/03 §4.4).
  /// Decline a skippable one with `ChallengeAnswer.skip`.
  Future<FlowStep> registerPasskey(PasskeyRegistrationChallenge challenge, {String? label}) =>
      _step(() => _api.registerPasskey(handle, challenge.id, label));

  /// Enrolls this device for push from a `push_enrollment` challenge (spec/03 §4.15). The device
  /// key is the SDK's DPoP key; the enrollment is kept once the server accepted it.
  Future<FlowStep> enrollPush(
    PushEnrollmentChallenge challenge, {
    required String deviceLabel,
    PushProviderRegistration registration = PushProviderRegistration.none,
  }) => _step(() => _api.enrollPush(handle, challenge.id, deviceLabel, registration.type, registration.id));

  int _captchaSolves = 0;
  String? _captchaSolve;

  /// Solves a `captcha` challenge's ALTCHA puzzle in the native SDK, off the UI thread, and answers it
  /// (spec/03 §4.22). Returns the next step: normally the username step; after a refused answer
  /// (`invalid_captcha`, `expired`, `missing_credential`) the set again with a fresh puzzle, which is
  /// solved the same way. The server caps the puzzles of one login (`access_denied`) and per address
  /// (`slow_down` with `retryAfter`); both end the flow and are thrown, like `server_error`.
  ///
  /// Throws `captcha_failed` when this version cannot solve the puzzle (see
  /// [CaptchaChallenge.isSolvable]); nothing is sent and the set stays. [cancelCaptcha], [cancel] and
  /// [dispose] stop the search: the call then fails with `flow_state` and nothing is sent. A new
  /// solve stops the one still running.
  Future<FlowStep> solveCaptcha(CaptchaChallenge challenge) async {
    if (!challenge.isSolvable) {
      throw NativeAuthException(
        NativeAuthErrorCode.captchaFailed,
        description: "The captcha vendor '${challenge.vendor}' or its puzzle is not supported by this SDK version",
      );
    }
    final solveId = '${++_captchaSolves}';
    final previous = _captchaSolve;
    _captchaSolve = solveId;
    if (previous != null && !_disposed) await bridged(() => _api.cancelCaptcha(handle, previous));
    try {
      return await _step(() => _api.respondWithCaptcha(handle, challenge.id, solveId));
    } finally {
      if (_captchaSolve == solveId) _captchaSolve = null;
    }
  }

  /// Stops the running [solveCaptcha], which then fails with `flow_state` without sending anything;
  /// the challenge set stays. Does nothing when no solve is running.
  Future<void> cancelCaptcha() async {
    final solveId = _captchaSolve;
    _captchaSolve = null;
    if (solveId == null || _disposed) return;
    await bridged(() => _api.cancelCaptcha(handle, solveId));
  }

  /// `action=cancel`: the server invalidates the session. Safe to call at any point; stops a running
  /// [solveCaptcha].
  Future<void> cancel() async {
    _pending = const [];
    if (_disposed) return;
    await cancelCaptcha();
    await bridged(() => _api.cancel(handle));
  }

  /// Releases the native flow and any credentials it produced that were not stored; stops a running
  /// [solveCaptcha].
  Future<void> dispose() async {
    if (_disposed) return;
    // The native flow stops its solve when disposed; one that has not started finds no flow.
    _captchaSolve = null;
    _disposed = true;
    await bridged(() => _api.disposeFlow(handle));
  }

  Future<FlowStep> _step(Future<FlowStepMessage> Function() call) async {
    if (_disposed) throw const NativeAuthException(NativeAuthErrorCode.flowState, description: 'The flow is disposed');
    final step = flowStepFromMessage(await bridged(call));
    _pending = step is ChallengesStep ? step.challenges : const [];
    if (step is AuthorizedStep) _kcActionStatus = step.kcActionStatus;
    return step;
  }
}

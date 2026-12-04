import 'dart:async';

import 'package:flutter/foundation.dart';

import '../answers.dart';
import '../challenges.dart';
import '../client.dart';
import '../credentials.dart';
import '../errors.dart';
import '../flow.dart';
import '../push.dart';

/// Outcome of a `NativeLoginView` (spec/05 §4).
sealed class NativeLoginResult {
  const NativeLoginResult();
}

/// The flow ended with tokens; store them with `CredentialsManager.store`.
final class NativeLoginAuthorized extends NativeLoginResult {
  const NativeLoginAuthorized(this.credentials, {this.kcActionStatus});
  final Credentials credentials;

  /// Outcome of an application-initiated action (spec/21); `null` without `kc_action`.
  final KcActionStatus? kcActionStatus;
}

final class NativeLoginCancelled extends NativeLoginResult {
  const NativeLoginCancelled();
}

/// A terminal error (`invalid_session`, `access_denied`, …): start a new flow to try again.
final class NativeLoginFailed extends NativeLoginResult {
  const NativeLoginFailed(this.error);
  final NativeAuthException error;
}

/// What the view shows.
sealed class NativeLoginPhase {
  const NativeLoginPhase();
}

final class NativeLoginStarting extends NativeLoginPhase {
  const NativeLoginStarting();
}

final class NativeLoginChallenges extends NativeLoginPhase {
  const NativeLoginChallenges(this.challenges, this.context, this.selected);

  final List<Challenge> challenges;
  final FlowContext context;

  /// The challenge on screen; the others are the alternatives.
  final Challenge selected;

  List<Challenge> get alternatives => challenges.where((c) => c.id != selected.id).toList();
}

final class NativeLoginRedirectToWeb extends NativeLoginPhase {
  const NativeLoginRedirectToWeb(this.request);
  final RedirectToWebRequest request;
}

final class NativeLoginFinished extends NativeLoginPhase {
  const NativeLoginFinished();
}

/// The challenge types the controller and the default widgets can answer: every spec/03 type but
/// `select`, which no server emits yet.
final Set<ChallengeType> answerableChallengeTypes = Set.unmodifiable(ChallengeType.known.where((t) => t.isSupported));

/// State behind `NativeLoginView`, the twin of the native UI layers' `NativeLoginModel`: drives the
/// flow, picks the screen, runs the passkey, saved-password, push-enrollment, captcha and browser
/// ceremonies, and offers to save a typed password. A [ChangeNotifier], so it is tested without
/// widgets and can drive an app's own screens.
class NativeLoginController extends ChangeNotifier {
  NativeLoginController({
    required this.kc,
    required this.flow,
    required this.onResult,
    this.autoSelectPasskey = false,
    this.offersSavedPasswords = true,
    this.offerToSavePassword = true,
    this.pushRegistration,
  });

  final KeycloakNative kc;

  /// An unstarted flow; [start] starts it.
  final NativeLoginFlow flow;
  final void Function(NativeLoginResult result) onResult;

  /// Run the passkey sheet as soon as a set offers `passkey`.
  final bool autoSelectPasskey;

  /// Show "Use a saved password" on the username and password screens.
  final bool offersSavedPasswords;

  /// After `AuthorizedStep` from a typed (or newly set) password, offer it to the password manager.
  final bool offerToSavePassword;

  /// The push provider a `push_enrollment` registers (the app's FCM or APNs token); `null` enrolls
  /// without delivery (`none`).
  final Future<PushProviderRegistration> Function()? pushRegistration;

  NativeLoginPhase _phase = const NativeLoginStarting();
  NativeLoginPhase get phase => _phase;

  int _inFlight = 0;
  bool get isSubmitting => _inFlight > 0;

  /// `true` while a `captcha` puzzle is being solved (spec/03 §4.22): the screen shows a short
  /// "Verifying…" status; the answer is submitted as soon as the number is found.
  bool get isVerifying => _verifying;
  bool _verifying = false;

  /// The running captcha solve, so the next one waits for it to settle (a re-solve stops and restarts).
  Future<void>? _captchaRun;
  int _captchaGeneration = 0;

  /// A user-facing error not attached to a challenge (network, passkey or browser failure…).
  String? _message;
  String? get message => _message;

  bool _started = false;
  bool _done = false;
  bool _disposed = false;

  /// The password of a saved password picked on the `username` step, answered to the `password`
  /// challenge that follows.
  String? _pendingSavedPassword;

  /// A typed password, offered for saving once the flow is authorized.
  SavedPassword? _typedPassword;
  String? _typedUsername;

  void start() {
    if (_started) return;
    _started = true;
    _perform(flow.start);
  }

  void submit(ChallengeAnswer answer, Challenge challenge) {
    switch (answer) {
      case UsernameAnswer(:final username):
        _typedUsername = username;
      case PasswordAnswer(:final password) || UpdatePasswordAnswer(:final password):
        _remember(password);
      default:
        break;
    }
    _perform(() => flow.respond(answer, challenge));
  }

  void usePasskey(PasskeyChallenge challenge, {bool preferImmediatelyAvailableCredentials = false}) =>
      _perform(() => flow.usePasskey(challenge, preferImmediatelyAvailableCredentials: preferImmediatelyAvailableCredentials));

  void registerPasskey(PasskeyRegistrationChallenge challenge, {String? label}) => _perform(() => flow.registerPasskey(challenge, label: label));

  void enrollPush(PushEnrollmentChallenge challenge, String deviceLabel) => _perform(() async {
    final registration = await pushRegistration?.call() ?? PushProviderRegistration.none;
    return flow.enrollPush(challenge, deviceLabel: deviceLabel, registration: registration);
  });

  /// Solves a `captcha` challenge's puzzle in the native SDK and submits it (spec/03 §4.22), with
  /// [isVerifying] on meanwhile. The default `CaptchaScreen` calls it when it appears and for every new
  /// set (the fresh puzzle after `invalid_captcha`, `expired` or `missing_credential`), and from "Try
  /// again" after `captcha_failed`, which stays on the screen. [cancelCaptcha] (the screen going away)
  /// stops the native search without an error; `slow_down`, `access_denied` and `server_error` end
  /// the flow. One solve runs at a time: a new one waits for the one it replaces to settle.
  Future<void> solveCaptcha(CaptchaChallenge challenge) {
    if (_done) return Future.value();
    final previous = _captchaRun;
    final generation = ++_captchaGeneration;
    _verifying = true;
    Future<void> run() async {
      if (previous != null) {
        await flow.cancelCaptcha();
        await previous;
      }
      if (generation != _captchaGeneration) return;
      if (_done) {
        _verifying = false;
        return;
      }
      try {
        await _perform(() => flow.solveCaptcha(challenge), dismissed: () => generation != _captchaGeneration);
      } finally {
        if (generation == _captchaGeneration) {
          _verifying = false;
          _notify();
        }
      }
    }

    final current = run();
    _captchaRun = current;
    return current;
  }

  /// Stops the running [solveCaptcha]; it ends without an error and the set stays. Does not notify
  /// listeners, so a screen can call it while it is disposed.
  void cancelCaptcha() {
    if (_captchaRun == null) return;
    _captchaGeneration += 1;
    _verifying = false;
    unawaited(flow.cancelCaptcha().catchError((Object _) {}));
  }

  /// Shows the saved-password sheet. On the `username` step the picked username is answered and its
  /// password kept for the `password` challenge that follows; on the `password` step the password is
  /// answered directly. A picked password is saved already, so it is not offered again.
  void useSavedPassword(Challenge challenge) => _perform(() async {
    final saved = await kc.pickSavedPassword();
    _typedPassword = null;
    if (challenge is PasswordChallenge) return flow.respond(ChallengeAnswer.password(saved.password), challenge);
    _pendingSavedPassword = saved.password;
    return flow.respond(ChallengeAnswer.username(saved.username), challenge);
  });

  void select(Challenge challenge) {
    final phase = _phase;
    if (phase is! NativeLoginChallenges || !phase.challenges.any((c) => c.id == challenge.id)) return;
    _phase = NativeLoginChallenges(phase.challenges, phase.context, challenge);
    _message = null;
    _notify();
  }

  void openBrowser() {
    if (_phase is! NativeLoginRedirectToWeb) return;
    _perform(() async {
      final credentials = await kc.webFallback.complete(flow);
      return AuthorizedStep(credentials, kcActionStatus: flow.kcActionStatus);
    });
  }

  Future<void> cancel() async {
    if (_done) return;
    _done = true;
    // flow.cancel stops the native search; its flow_state is not a failure.
    _captchaGeneration += 1;
    _verifying = false;
    try {
      await flow.cancel();
    } on NativeAuthException {
      // The server session ends either way.
    }
    _phase = const NativeLoginFinished();
    _notify();
    onResult(const NativeLoginCancelled());
  }

  void _remember(String password) {
    final phase = _phase;
    final username = (phase is NativeLoginChallenges ? phase.context.username : null) ?? _typedUsername;
    if (username != null) _typedPassword = SavedPassword(username, password);
  }

  /// Runs [body] and applies its step; an error is ignored when [dismissed] says the caller gave up.
  Future<void> _perform(Future<FlowStep> Function() body, {bool Function()? dismissed}) async {
    if (_done) return;
    _inFlight += 1;
    _message = null;
    _notify();
    try {
      // A step is applied even when the caller gave up: the server has moved on.
      await _apply(await body());
    } on NativeAuthException catch (e) {
      _pendingSavedPassword = null;
      if (dismissed?.call() ?? false) return;
      switch (e.code) {
        // Not a flow failure: the set stays, the user may pick another way.
        case NativeAuthErrorCode.webFallbackCancelled || NativeAuthErrorCode.passkeyCancelled || NativeAuthErrorCode.savedPasswordCancelled:
          break;
        case NativeAuthErrorCode.networkError ||
            NativeAuthErrorCode.webFallbackFailed ||
            NativeAuthErrorCode.passkeyFailed ||
            NativeAuthErrorCode.passkeyUnavailable ||
            NativeAuthErrorCode.rpIdMismatch ||
            NativeAuthErrorCode.savedPasswordUnavailable ||
            NativeAuthErrorCode.dpopKeyError ||
            NativeAuthErrorCode.unsupportedChallenge ||
            // spec/03 §4.22: this device could not solve the puzzle; the screen offers "Try again".
            NativeAuthErrorCode.captchaFailed:
          _message = e.description ?? e.code;
        default:
          // Terminal (invalid_session, access_denied, …): the flow is over.
          _done = true;
          _phase = const NativeLoginFinished();
          onResult(NativeLoginFailed(e));
      }
    } finally {
      _inFlight -= 1;
      _notify();
    }
  }

  Future<void> _apply(FlowStep step) async {
    switch (step) {
      case ChallengesStep(:final challenges, :final context):
        // A password that came back with an error was wrong: never offer it for saving.
        if (challenges.any((c) => c is PasswordChallenge && c.error != null)) _typedPassword = null;
        final saved = _pendingSavedPassword;
        if (saved != null) {
          _pendingSavedPassword = null;
          final password = challenges.whereType<PasswordChallenge>().where((c) => c.error == null).firstOrNull;
          if (password != null) {
            _phase = NativeLoginChallenges(challenges, context, password);
            // In the same call, so the screen stays busy until the answer is in.
            return _apply(await flow.respond(ChallengeAnswer.password(saved), password));
          }
        }
        final previous = _phase is NativeLoginChallenges ? (_phase as NativeLoginChallenges).selected : null;
        final selected = _pick(challenges, previous);
        _phase = NativeLoginChallenges(challenges, context, selected);
        if (autoSelectPasskey && selected is PasskeyChallenge && selected.error == null) {
          _notify();
          usePasskey(selected);
        }
      case AuthorizedStep(:final credentials, :final kcActionStatus):
        _done = true;
        final typed = _typedPassword;
        _typedPassword = null;
        if (typed != null && offerToSavePassword) {
          try {
            await kc.savePassword(typed.username, typed.password);
          } on NativeAuthException {
            // Closing the prompt or having no password manager does not change the outcome.
          }
        }
        _phase = const NativeLoginFinished();
        onResult(NativeLoginAuthorized(credentials, kcActionStatus: kcActionStatus));
      case RedirectToWebStep(:final request):
        _phase = NativeLoginRedirectToWeb(request);
    }
  }

  /// The entry to show: the one that just failed (it carries `error`), else the previously shown
  /// type when it is still offered, else the first answerable entry (server order = flow order).
  static Challenge _pick(List<Challenge> challenges, Challenge? previous) {
    bool answerable(Challenge c) => answerableChallengeTypes.contains(c.type);
    for (final c in challenges) {
      if (c.error != null && answerable(c)) return c;
    }
    if (previous != null) {
      for (final c in challenges) {
        if (c.type == previous.type && answerable(c)) return c;
      }
    }
    return challenges.firstWhere(answerable, orElse: () => challenges.first);
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}

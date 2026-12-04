import 'dart:convert';

/// Challenge types of spec/03 §4. Types this version cannot name are kept as [ChallengeType.unknown]
/// values with their wire string, so an app can show "update the app or use the web" (spec/03
/// §4.11). Two types are equal when their [wire] values are.
final class ChallengeType {
  const ChallengeType._(this.wire);

  /// A type this version of the plugin does not know.
  const ChallengeType.unknown(this.wire);

  final String wire;

  static const username = ChallengeType._('username');
  static const password = ChallengeType._('password');
  static const passkey = ChallengeType._('passkey');
  static const passkeyRegistration = ChallengeType._('passkey_registration');
  static const totp = ChallengeType._('totp');
  static const otp = ChallengeType._('otp');
  static const push = ChallengeType._('push');
  static const recoveryCode = ChallengeType._('recovery_code');
  static const select = ChallengeType._('select');

  // Native required actions (spec/03 §4.12–§4.15).
  static const updatePassword = ChallengeType._('update_password');
  static const verifyEmail = ChallengeType._('verify_email');
  static const terms = ChallengeType._('terms');
  static const pushEnrollment = ChallengeType._('push_enrollment');

  // PIN extension (spec/03 §4.17, §4.18): the PIN factor and its set-PIN required action. Servers
  // advertise them only when the extension is installed.
  static const pin = ChallengeType._('pin');
  static const pinSetup = ChallengeType._('pin_setup');

  // Organizations extension (spec/03 §4.20): choose the active organization. Servers advertise it
  // only when native-auth-orgs and Phase Two's keycloak-orgs are installed.
  static const organizationSelect = ChallengeType._('organization_select');

  // Magic link extension (spec/03 §4.21): approve the sign-in from an emailed link. Servers advertise
  // it only when native-auth-magic-link and Phase Two's keycloak-magic-link are installed.
  static const magicLink = ChallengeType._('magic_link');

  // Captcha extension (spec/03 §4.22): an ALTCHA proof of work before the username step. Servers
  // advertise it only when native-auth-captcha and keycloak-bot-protection are installed and the
  // realm's vendor is altcha. Solved natively with `NativeLoginFlow.solveCaptcha`.
  static const captcha = ChallengeType._('captcha');

  // New-user registration (spec/22 phase 3), when the native-auth-registration module is installed.
  // Modeled so apps can read it; this version has no answer for it yet (see [isSupported]).
  static const registration = ChallengeType._('registration');

  static const List<ChallengeType> known = [
    username, password, passkey, passkeyRegistration, totp, otp, push, recoveryCode, select, //
    updatePassword, verifyEmail, terms, pushEnrollment, pin, pinSetup, organizationSelect, magicLink, //
    registration, captcha,
  ];

  static ChallengeType fromWire(String wire) =>
      known.firstWhere((type) => type.wire == wire, orElse: () => ChallengeType.unknown(wire));

  bool get isKnown => known.contains(this);

  /// Whether the native SDKs have an answer for the type (their `isSupported`). `select` is specified
  /// (spec/03 §4.9) but no server-side authenticator emits it yet; `registration` has no Flutter answer
  /// yet.
  bool get isSupported => isKnown && this != select && this != registration;

  /// A required action served in-band (spec/03 §4.11): the single entry of its set, whose `id` is
  /// the native required action's provider id.
  bool get isRequiredAction =>
      this == passkeyRegistration ||
      this == updatePassword ||
      this == verifyEmail ||
      this == terms ||
      this == pushEnrollment ||
      this == pinSetup;

  @override
  bool operator ==(Object other) => other is ChallengeType && other.wire == wire;

  @override
  int get hashCode => wire.hashCode;

  @override
  String toString() => wire;
}

/// `error` of a descriptor: the previous attempt at this challenge failed (spec/03 §3.3). A value
/// to show next to the field, not a thrown error.
final class ChallengeError {
  const ChallengeError(this.code, this.message);

  final String code;
  final String? message;

  static const invalidCredential = 'invalid_credential';
  static const invalidUser = 'invalid_user';
  static const missingCredential = 'missing_credential';
  static const invalidAttestation = 'invalid_attestation';

  /// `otp`: the code expired or was used up; resend.
  static const expiredCode = 'expired_code';

  /// `otp`, `magic_link`: another send before `resend_allowed_at`; not a failure. For `magic_link` the
  /// link already sent still works and polling goes on.
  static const resendTooSoon = 'resend_too_soon';
  static const passwordMismatch = 'password_mismatch';
  static const invalidPassword = 'invalid_password';
  static const denied = 'denied';

  /// `push`: the pending approval expired unanswered. `magic_link`: no link is pending or it expired
  /// (`sent` is `false`); `ChallengeAnswer.magicLinkSend()` sends a new one (spec/03 §4.21).
  static const expired = 'expired';

  /// `pin`: the PIN reached its attempt limit and must be reset (on the web or by an administrator);
  /// every further attempt fails, `retryRemaining` is 0 (spec/03 §4.17).
  static const credentialLocked = 'credential_locked';

  /// `pin_setup`: `pin_confirm` differed (spec/03 §4.18).
  static const pinMismatch = 'pin_mismatch';

  /// `pin_setup`: not exactly `length` digits.
  static const invalidFormat = 'invalid_format';

  /// `pin_setup`: rejected as easy to guess (all the same digit, a simple run).
  static const weakPin = 'weak_pin';

  /// `organization_select`: `organization_id` is not one of the user's organizations (spec/03
  /// §4.20); not a failed attempt. An empty `organization_id` is [missingCredential].
  static const invalidOrganization = 'invalid_organization';

  /// `captcha`: the solution was wrong, tampered with, used before or issued for another login; the
  /// descriptor carries a fresh puzzle (spec/03 §4.22).
  static const invalidCaptcha = 'invalid_captcha';

  @override
  bool operator ==(Object other) => other is ChallengeError && other.code == code && other.message == message;

  @override
  int get hashCode => Object.hash(code, message);

  @override
  String toString() => 'ChallengeError($code)';
}

/// The fields every descriptor has (spec/03 §3.3).
final class ChallengeDescriptor {
  const ChallengeDescriptor({
    required this.id,
    required this.type,
    this.label,
    this.required = true,
    this.error,
    this.hasRetry = false,
    this.retryRemaining,
    this.isSkippable = false,
    this.params = const {},
  });

  /// `challenge_id`: the execution id, or the required action's provider id.
  final String id;
  final ChallengeType type;
  final String? label;
  final bool required;
  final ChallengeError? error;
  final bool hasRetry;

  /// Attempts left before the realm's brute-force protection locks the account.
  final int? retryRemaining;

  /// The user may decline this required action for this login with `ChallengeAnswer.skip`.
  final bool isSkippable;

  /// The raw `params` object.
  final Map<String, Object?> params;
}

/// A challenge of the current set, one subclass per type with typed views of `params`. Build an
/// answer with [ChallengeAnswer] and pass it with this challenge to `NativeLoginFlow.respond`.
sealed class Challenge {
  Challenge(this.descriptor);

  final ChallengeDescriptor descriptor;

  String get id => descriptor.id;
  ChallengeType get type => descriptor.type;
  String? get label => descriptor.label;
  bool get required => descriptor.required;
  ChallengeError? get error => descriptor.error;
  int? get retryRemaining => descriptor.retryRemaining;
  bool get isSkippable => descriptor.isSkippable;
  Map<String, Object?> get params => descriptor.params;

  /// `pin` with `credential_locked` (spec/03 §4.17): the PIN cannot be used until it is reset;
  /// another attempt always fails, so offer cancel (or another alternative) instead.
  bool get isLocked => error?.code == ChallengeError.credentialLocked;

  /// The typed subclass for [descriptor.type]; [UnknownChallenge] for types this version cannot name.
  factory Challenge.fromDescriptor(ChallengeDescriptor descriptor) {
    final type = descriptor.type;
    if (type == ChallengeType.username) return UsernameChallenge(descriptor);
    if (type == ChallengeType.password) return PasswordChallenge(descriptor);
    if (type == ChallengeType.totp) return TotpChallenge(descriptor);
    if (type == ChallengeType.otp) return OtpChallenge(descriptor);
    if (type == ChallengeType.passkey) return PasskeyChallenge(descriptor);
    if (type == ChallengeType.passkeyRegistration) return PasskeyRegistrationChallenge(descriptor);
    if (type == ChallengeType.push) return PushChallenge(descriptor);
    if (type == ChallengeType.pushEnrollment) return PushEnrollmentChallenge(descriptor);
    if (type == ChallengeType.recoveryCode) return RecoveryCodeChallenge(descriptor);
    if (type == ChallengeType.updatePassword) return UpdatePasswordChallenge(descriptor);
    if (type == ChallengeType.verifyEmail) return VerifyEmailChallenge(descriptor);
    if (type == ChallengeType.terms) return TermsChallenge(descriptor);
    if (type == ChallengeType.pin) return PinChallenge(descriptor);
    if (type == ChallengeType.pinSetup) return PinSetupChallenge(descriptor);
    if (type == ChallengeType.organizationSelect) return OrganizationSelectChallenge(descriptor);
    if (type == ChallengeType.magicLink) return MagicLinkChallenge(descriptor);
    if (type == ChallengeType.registration) return RegistrationChallenge(descriptor);
    if (type == ChallengeType.captcha) return CaptchaChallenge(descriptor);
    return UnknownChallenge(descriptor);
  }

  @override
  bool operator ==(Object other) =>
      other is Challenge &&
      other.id == id &&
      other.type == type &&
      other.error == error &&
      other.retryRemaining == retryRemaining &&
      jsonEncode(other.params) == jsonEncode(params);

  @override
  int get hashCode => Object.hash(id, type);

  @override
  String toString() => 'Challenge($type, id=$id)';
}

/// spec/03 §4.1.
final class UsernameChallenge extends Challenge {
  UsernameChallenge(super.descriptor);

  bool get allowEmail => _bool(params['allow_email']) ?? false;
  String? get hint => _string(params['hint']);
}

/// spec/03 §4.2.
final class PasswordChallenge extends Challenge {
  PasswordChallenge(super.descriptor);

  bool get usernameKnown => _bool(params['username_known']) ?? true;
}

/// One enrolled authenticator of a [TotpChallenge].
final class TotpCredential {
  const TotpCredential(this.id, this.label);

  final String id;
  final String label;
}

/// spec/03 §4.5.
final class TotpChallenge extends Challenge {
  TotpChallenge(super.descriptor);

  int get digits => _int(params['digits']) ?? 6;
  int get period => _int(params['period']) ?? 30;
  String? get algorithm => _string(params['algorithm']);
  List<TotpCredential> get credentials => [
    for (final entry in _list(params['credentials']))
      if (_string(_map(entry)['id']) case final id?) TotpCredential(id, _string(_map(entry)['label']) ?? ''),
  ];
}

/// spec/03 §4.6: a code delivered by email or SMS.
final class OtpChallenge extends Challenge {
  OtpChallenge(super.descriptor);

  /// `email` | `sms`
  String get channel => _string(params['channel']) ?? 'email';
  String? get destinationMasked => _string(params['destination_masked']);
  int get digits => _int(params['digits']) ?? 6;
  int? get ttl => _int(params['ttl']);

  /// `false` while the server waits for `ChallengeAnswer.otpResend` to send the first code.
  bool get sent => _bool(params['sent']) ?? false;
  DateTime? get resendAllowedAt => _instant(params['resend_allowed_at']);
}

/// spec/03 §4.3. The ceremony runs in the native SDK (spec/18 §5).
final class PasskeyChallenge extends Challenge {
  PasskeyChallenge(super.descriptor);

  String? get rpId => _string(params['rp_id']);
  String get userVerification => _string(params['user_verification']) ?? 'preferred';

  /// `true` when `allow_credentials` is empty: a username-less login.
  bool get discoverable => _bool(params['discoverable']) ?? _list(params['allow_credentials']).isEmpty;
}

/// spec/03 §4.4. The ceremony runs in the native SDK (spec/18 §5).
final class PasskeyRegistrationChallenge extends Challenge {
  PasskeyRegistrationChallenge(super.descriptor);

  String? get rpId => _string(_map(params['rp'])['id']);
  String? get rpName => _string(_map(params['rp'])['name']);
  String? get userName => _string(_map(params['user'])['name']);
  String? get userDisplayName => _string(_map(params['user'])['display_name']);
}

/// spec/03 §4.7: approve the sign-in on an enrolled device.
final class PushChallenge extends Challenge {
  PushChallenge(super.descriptor);

  bool get sent => _bool(params['sent']) ?? false;
  DateTime? get expiresAt => _instant(params['expires_at']);

  /// Seconds between `ChallengeAnswer.pushPoll` answers.
  int get pollInterval {
    final value = _int(params['poll_interval']) ?? 3;
    return value < 1 ? 1 : value;
  }

  /// `pending` | `approved` | `denied` | `expired`
  String? get status => _string(params['status']);

  /// Number match: the number this client shows; the user picks it on the device.
  String? get userVerificationNumber {
    final verification = _map(params['user_verification']);
    return _string(verification['type']) == 'number_match' ? _string(verification['number']) : null;
  }

  List<String> get devices => [
    for (final device in _list(params['devices']))
      ?_string(_map(device)['label']),
  ];
  DateTime? get resendAllowedAt => _instant(params['resend_allowed_at']);
  bool get isPending => sent && (status == null || status == 'pending');
}

/// spec/03 §4.15. The device key and the enrollment JWT stay in the native SDK (spec/18 §5).
final class PushEnrollmentChallenge extends Challenge {
  PushEnrollmentChallenge(super.descriptor);

  int? get expiresIn => _int(params['expires_in']);
  String? get userId => _string(params['user_id']);
}

/// spec/03 §4.8.
final class RecoveryCodeChallenge extends Challenge {
  RecoveryCodeChallenge(super.descriptor);

  int? get remaining => _int(params['remaining']);
  int? get warningThreshold => _int(params['warning_threshold']);
  bool get shouldWarn => remaining != null && warningThreshold != null && remaining! <= warningThreshold!;
}

/// spec/03 §4.12.
final class UpdatePasswordChallenge extends Challenge {
  UpdatePasswordChallenge(super.descriptor);

  String? get username => _string(params['username']);

  /// Keycloak policy id → configured value (`length: 8`, `digits: 1`, `notUsername: true`, …).
  Map<String, Object?> get policy => _map(params['policy']);
  int? get minimumLength => _int(policy['length']);
  int? get maximumLength => _int(policy['maxLength']);

  /// The suggested default for "Sign out of other devices" when the server offers it (spec/21 D5);
  /// `null` when it does not (older servers): then don't show the option or send the field.
  bool? get logoutOtherSessions => _bool(params['logout_other_sessions']);
}

/// spec/03 §4.13.
final class VerifyEmailChallenge extends Challenge {
  VerifyEmailChallenge(super.descriptor);

  String? get emailMasked => _string(params['email_masked']);
  int get digits => _int(params['digits']) ?? 6;
  int? get ttl => _int(params['ttl']);
  bool get sent => _bool(params['sent']) ?? false;
  DateTime? get resendAllowedAt => _instant(params['resend_allowed_at']);
}

/// spec/03 §4.14.
final class TermsChallenge extends Challenge {
  TermsChallenge(super.descriptor);

  String? get text => _string(params['text']);
  Uri? get url => switch (_string(params['url'])) {
    final value? => Uri.tryParse(value),
    null => null,
  };
  String? get version => _string(params['version']);
}

/// spec/03 §4.17: the PIN factor (PIN extension).
final class PinChallenge extends Challenge {
  PinChallenge(super.descriptor);

  /// The length of the user's stored PIN: show that many slots and a numeric keypad.
  int get length => _int(params['length']) ?? 4;
}

/// spec/03 §4.18: set a PIN (required action of the PIN extension).
final class PinSetupChallenge extends Challenge {
  PinSetupChallenge(super.descriptor);

  /// The PIN length the realm asks for.
  int get length => _int(params['length']) ?? 4;

  /// Whether [pin] has the shape the server accepts (exactly [length] ASCII digits); the server
  /// always validates (and also rejects weak PINs).
  bool isWellFormed(String pin) => pin.length == length && RegExp(r'^[0-9]*$').hasMatch(pin);
}

/// spec/03 §4.20: choose the active organization (organizations extension). Answer with
/// `ChallengeAnswer.organizationSelect(organization.id)`.
final class OrganizationSelectChallenge extends Challenge {
  OrganizationSelectChallenge(super.descriptor);

  /// The user's memberships, in the server's order.
  List<OrganizationOption> get organizations => [
    for (final entry in _list(params['organizations']))
      if (_string(_map(entry)['id']) case final id? when id.isNotEmpty)
        OrganizationOption(id: id, name: _string(_map(entry)['name']) ?? '', displayName: _string(_map(entry)['display_name'])),
  ];

  /// The current active organization when it is still one of [organizations]: preselect it.
  String? get activeId => switch (_string(params['active_id'])) {
    final id? when organizations.any((o) => o.id == id) => id,
    _ => null,
  };
}

/// One membership of an [OrganizationSelectChallenge].
final class OrganizationOption {
  const OrganizationOption({required this.id, required this.name, this.displayName});

  final String id;
  final String name;

  /// The organization's display name, when it has one.
  final String? displayName;

  /// What to show: [displayName], else [name], else [id].
  String get title => switch (displayName) {
    final d? when d.isNotEmpty => d,
    _ => name.isNotEmpty ? name : id,
  };

  @override
  bool operator ==(Object other) => other is OrganizationOption && other.id == id && other.name == name && other.displayName == displayName;

  @override
  int get hashCode => Object.hash(id, name, displayName);

  @override
  String toString() => 'OrganizationOption($id, $title)';
}

/// spec/03 §4.21: approve the sign-in from a link emailed to the user (magic link extension). Send the
/// link with `ChallengeAnswer.magicLinkSend()`, then answer `ChallengeAnswer.magicLinkPoll()` every
/// [pollInterval] seconds while [isPending], with the latest challenge, until the link is opened.
final class MagicLinkChallenge extends Challenge {
  MagicLinkChallenge(super.descriptor);

  /// `true` once a link was emailed; `false` while the server waits for `magicLinkSend`, and again
  /// after `expired`.
  bool get sent => _bool(params['sent']) ?? false;

  /// `pending` while the emailed link has not been opened.
  String? get status => _string(params['status']);

  /// Where the link goes, masked (`b***@example.com`); never the full address.
  String? get emailMasked => _string(params['email_masked']);

  /// Seconds between `ChallengeAnswer.magicLinkPoll` answers.
  int get pollInterval {
    final value = _int(params['poll_interval']) ?? 3;
    return value < 1 ? 1 : value;
  }

  /// When the emailed link stops working.
  DateTime? get expiresAt => _instant(params['expires_at']);

  /// Earliest time another `magicLinkSend` is accepted.
  DateTime? get resendAllowedAt => _instant(params['resend_allowed_at']);

  /// `true` while a poll is worthwhile: a link was sent (`expired` sets [sent] to `false`).
  bool get isPending => sent;

  /// Whether [expiresAt] has passed by the local clock; the server's `expired` is authoritative.
  bool isExpired([DateTime? now]) {
    final expires = expiresAt;
    return expires != null && !expires.isAfter(now ?? DateTime.now());
  }
}

/// spec/03 §4.22: an ALTCHA proof of work before the username step (captcha extension): find the
/// number `n` in `[0, maxNumber]` with `hex(hash(salt + n)) == challenge`, then answer with ALTCHA's
/// `base64({"algorithm","challenge","number","salt","signature"})`. `NativeLoginFlow.solveCaptcha`
/// does both in the native SDK, off the UI thread; `ChallengeAnswer.captcha(payload)` sends a payload
/// solved elsewhere.
final class CaptchaChallenge extends Challenge {
  CaptchaChallenge(super.descriptor);

  /// Whether this version can solve the puzzle: the vendor is `altcha`, the algorithm `SHA-512` or
  /// `SHA-256`, and the params are complete. Otherwise `solveCaptcha` fails with `captcha_failed`
  /// and the default screen asks to update the app.
  bool get isSolvable =>
      vendor == 'altcha' &&
      (algorithm == 'SHA-512' || algorithm == 'SHA-256') &&
      challenge != null &&
      salt != null &&
      signature != null &&
      (maxNumber ?? -1) >= 0;

  /// The vendor; `altcha` is the only one served.
  String get vendor => _string(params['vendor']) ?? 'altcha';

  /// `SHA-512` (the default) or `SHA-256`.
  String? get algorithm => _string(params['algorithm']);

  /// Hex digest of [salt] followed by the secret number.
  String? get challenge => _string(params['challenge']);

  /// The signed parameters, ending in `&`; echoed back unchanged.
  String? get salt => _string(params['salt']);

  /// Upper bound of the secret number.
  int? get maxNumber => _int(params['maxnumber']);

  /// The server's signature; echoed back unchanged.
  String? get signature => _string(params['signature']);
}

/// spec/22 phase 3: the registration form, from the realm's declarative user profile.
final class RegistrationChallenge extends Challenge {
  RegistrationChallenge(super.descriptor);

  List<RegistrationAttribute> get attributes => [
    for (final entry in _list(params['attributes']))
      if (_string(_map(entry)['name']) != null) RegistrationAttribute(_map(entry)),
  ];

  /// Keycloak policy id → configured value, like [UpdatePasswordChallenge.policy].
  Map<String, Object?> get passwordPolicy => _map(params['password_policy']);
  bool get emailAsUsername => _bool(params['email_as_username']) ?? false;

  /// Attribute (or `password`, `password_confirm`) → messages, after an `invalid_profile` answer.
  Map<String, List<String>> get fieldErrors => {
    for (final entry in _map(params['field_errors']).entries)
      entry.key: [for (final m in _list(entry.value)) if (m is String) m],
  };
}

/// One field of [RegistrationChallenge]: an attribute of the realm's user profile.
final class RegistrationAttribute {
  const RegistrationAttribute(this.raw);

  final Map<String, Object?> raw;

  String get name => _string(raw['name']) ?? '';

  /// Resolved through the login theme (`${firstName}` → "First name").
  String get displayName => _string(raw['display_name']) ?? name;
  bool get required => _bool(raw['required']) ?? false;
  bool get multivalued => _bool(raw['multivalued']) ?? false;
  String? get group => _string(raw['group']);
  String? get defaultValue => _string(raw['default_value']);

  /// Keycloak's `inputType` annotation: `text`, `textarea`, `select`, `multiselect`, `html5-email`, …
  String? get inputType => _string(raw['input_type']);
  List<String> get options => [for (final o in _list(raw['options'])) if (o is String) o];
  Map<String, Object?> get validators => _map(raw['validators']);
  Map<String, Object?> get annotations => _map(raw['annotations']);
}

/// A type this version cannot answer (or `select`, which no server emits yet). Answer it with
/// `ChallengeAnswer.custom` if the app knows it, or let the user finish on the web.
final class UnknownChallenge extends Challenge {
  UnknownChallenge(super.descriptor);
}

/// Informational `context` of a challenge response (spec/03 §3.2).
final class FlowContext {
  const FlowContext([this.raw = const {}]);

  final Map<String, Object?> raw;

  String? get username => _string(raw['username']);
  String? get displayName => _string(raw['display_name']);
  String? get clientName => _string(raw['client_name']);
  String? get acrRequested => _string(raw['acr_requested']);
  bool get stepUp => _bool(raw['step_up']) ?? false;
}

/// A `redirect_to_web` answer (spec/03 §3.4): finish this login in the browser.
final class RedirectToWebRequest {
  const RedirectToWebRequest({
    required this.redirectUri,
    this.expiresIn,
    this.state,
    this.reason,
    this.errorDescription,
    this.raw = const {},
  });

  final String redirectUri;
  final int? expiresIn;
  final String? state;

  /// Informational, e.g. `required_action:UPDATE_PASSWORD`.
  final String? reason;
  final String? errorDescription;
  final Map<String, Object?> raw;
}

String? _string(Object? value) => value is String ? value : null;

bool? _bool(Object? value) => value is bool ? value : null;

int? _int(Object? value) => switch (value) {
  final int v => v,
  final double v when v == v.roundToDouble() => v.toInt(),
  _ => null,
};

List<Object?> _list(Object? value) => value is List ? value.cast<Object?>() : const [];

Map<String, Object?> _map(Object? value) => value is Map ? value.cast<String, Object?>() : const {};

/// Seconds since the epoch, as the protocol sends instants.
DateTime? _instant(Object? value) =>
    value is num ? DateTime.fromMillisecondsSinceEpoch((value * 1000).round(), isUtc: true) : null;

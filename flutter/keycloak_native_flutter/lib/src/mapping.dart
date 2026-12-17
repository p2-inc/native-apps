// Pigeon messages <-> the public Dart model. Internal: apps see only the model.
import 'dart:convert';

import 'answers.dart';
import 'challenges.dart';
import 'credentials.dart';
import 'errors.dart';
import 'flow.dart';
import 'messages.g.dart';

Map<String, Object?> decodeObject(String? json) {
  if (json == null || json.isEmpty) return const {};
  final decoded = jsonDecode(json);
  return decoded is Map ? decoded.cast<String, Object?>() : const {};
}

Challenge challengeFromMessage(ChallengeMessage m) => Challenge.fromDescriptor(
  ChallengeDescriptor(
    id: m.id,
    type: ChallengeType.fromWire(m.type),
    label: m.label,
    required: m.required,
    error: m.errorCode == null ? null : ChallengeError(m.errorCode!, m.errorMessage),
    hasRetry: m.hasRetry ?? false,
    retryRemaining: m.retryRemaining,
    isSkippable: m.skippable,
    params: decodeObject(m.paramsJson),
  ),
);

Credentials credentialsFromMessage(CredentialsMessage m) => Credentials(
  accessToken: m.accessToken,
  tokenType: m.tokenType,
  idToken: m.idToken,
  scope: m.scope,
  expiresAt: DateTime.fromMillisecondsSinceEpoch(m.expiresAtMillis, isUtc: true),
  refreshExpiresAt: m.refreshExpiresAtMillis == null ? null : DateTime.fromMillisecondsSinceEpoch(m.refreshExpiresAtMillis!, isUtc: true),
  issuedAt: DateTime.fromMillisecondsSinceEpoch(m.issuedAtMillis, isUtc: true),
  hasRefreshToken: m.hasRefreshToken,
  handle: m.handle.isEmpty ? null : m.handle,
);

RedirectToWebRequest redirectFromMessage(RedirectToWebMessage m) => RedirectToWebRequest(
  redirectUri: m.redirectUri,
  expiresIn: m.expiresIn,
  state: m.state,
  reason: m.reason,
  errorDescription: m.errorDescription,
  raw: decodeObject(m.rawJson),
);

FlowStep flowStepFromMessage(FlowStepMessage m) => switch (m.kind) {
  FlowStepKind.challenges => ChallengesStep(
    [for (final c in m.challenges) challengeFromMessage(c)],
    FlowContext(decodeObject(m.contextJson)),
  ),
  FlowStepKind.authorized => AuthorizedStep(
    credentialsFromMessage(m.credentials!),
    kcActionStatus: m.kcActionStatus == null ? null : KcActionStatus.fromWire(m.kcActionStatus!),
  ),
  FlowStepKind.redirectToWeb => RedirectToWebStep(redirectFromMessage(m.redirectToWeb!)),
};

AnswerMessage answerToMessage(ChallengeAnswer answer) => switch (answer) {
  UsernameAnswer(:final username) => AnswerMessage(kind: AnswerKind.username, value: username),
  PasswordAnswer(:final password) => AnswerMessage(kind: AnswerKind.password, value: password),
  TotpAnswer(:final code, :final credentialId) => AnswerMessage(kind: AnswerKind.totp, value: code, credentialId: credentialId),
  OtpAnswer(:final code) => AnswerMessage(kind: AnswerKind.otp, value: code),
  OtpResendAnswer() => AnswerMessage(kind: AnswerKind.otpResend),
  UpdatePasswordAnswer(:final password, :final confirm, :final logoutOtherSessions) => AnswerMessage(
    kind: AnswerKind.updatePassword,
    value: password,
    confirm: confirm,
    logoutOtherSessions: logoutOtherSessions,
  ),
  VerifyEmailAnswer(:final code) => AnswerMessage(kind: AnswerKind.verifyEmail, value: code),
  VerifyEmailResendAnswer() => AnswerMessage(kind: AnswerKind.verifyEmailResend),
  TermsAnswer(:final accepted) => AnswerMessage(kind: AnswerKind.terms, accepted: accepted),
  RecoveryCodeAnswer(:final code) => AnswerMessage(kind: AnswerKind.recoveryCode, value: code),
  PushResendAnswer() => AnswerMessage(kind: AnswerKind.pushResend),
  PushPollAnswer() => AnswerMessage(kind: AnswerKind.pushPoll),
  PushEnrollmentCheckAnswer() => AnswerMessage(kind: AnswerKind.pushEnrollmentCheck),
  PinAnswer(:final pin) => AnswerMessage(kind: AnswerKind.pin, value: pin),
  PinSetupAnswer(:final pin, :final confirm) => AnswerMessage(kind: AnswerKind.pinSetup, value: pin, confirm: confirm),
  OrganizationSelectAnswer(:final organizationId) => AnswerMessage(kind: AnswerKind.organizationSelect, value: organizationId),
  MagicLinkSendAnswer() => AnswerMessage(kind: AnswerKind.magicLinkSend),
  MagicLinkPollAnswer() => AnswerMessage(kind: AnswerKind.magicLinkPoll),
  SkipAnswer(:final type) => AnswerMessage(kind: AnswerKind.skip, type: type.wire),
  CustomAnswer(:final type, :final fields) => AnswerMessage(
    kind: AnswerKind.custom,
    type: type.wire,
    fields: [for (final (name, value) in fields) FormFieldMessage(name: name, value: value)],
  ),
};

LoginParametersMessage parametersToMessage(LoginParameters p) => LoginParametersMessage(
  scope: p.scope,
  acrValues: p.acrValues,
  loginHint: p.loginHint,
  accountHint: p.accountHint,
  prompt: p.prompt,
  maxAge: p.maxAge,
  nonce: p.nonce,
  uiLocales: p.uiLocales,
  deviceName: p.deviceName,
  deviceId: p.deviceId,
  kcAction: p.kcAction,
  additionalParameters: _additionalParameters(p),
  continuationParameters: p.continuationParameters,
);

/// `claims` travels to the native SDKs as a serialized additional parameter, which they send as is;
/// one already in [LoginParameters.additionalParameters] is refused.
Map<String, String> _additionalParameters(LoginParameters p) {
  final claims = p.claims;
  if (claims == null) return p.additionalParameters;
  if (p.additionalParameters.containsKey('claims')) {
    throw const NativeAuthException(
      NativeAuthErrorCode.invalidParameter,
      description: "Extra field 'claims' is empty, reserved or already set by the request",
    );
  }
  return {...p.additionalParameters, 'claims': LoginParameters.serializeClaims(claims)};
}

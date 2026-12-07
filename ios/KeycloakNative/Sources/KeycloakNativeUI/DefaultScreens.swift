import KeycloakNativeCore
import SwiftUI

/// Routes a challenge to its default screen (spec/05 §4 "Provided default screens").
struct DefaultChallengeScreen: View {
  let presentation: ChallengePresentationContext

  var body: some View {
    switch presentation.challenge.type {
    case .username: UsernameScreen(presentation: presentation)
    case .password: PasswordScreen(presentation: presentation)
    case .totp: TOTPScreen(presentation: presentation)
    case .otp: OTPScreen(presentation: presentation)
    case .passkey: PasskeyScreen(presentation: presentation)
    case .passkeyRegistration: PasskeyRegistrationScreen(presentation: presentation)
    case .updatePassword: UpdatePasswordScreen(presentation: presentation)
    case .verifyEmail: VerifyEmailScreen(presentation: presentation)
    case .terms: TermsScreen(presentation: presentation)
    case .recoveryCode: RecoveryCodeScreen(presentation: presentation)
    case .push: PushScreen(presentation: presentation)
    case .pushEnrollment: PushEnrollmentScreen(presentation: presentation)
    case .pin: PinScreen(presentation: presentation)
    case .pinSetup: PinSetupScreen(presentation: presentation)
    case .organizationSelect: OrganizationSelectScreen(presentation: presentation)
    case .magicLink: MagicLinkScreen(presentation: presentation)
    case .captcha:
      // A vendor (or puzzle) this version cannot solve is answered by updating the app.
      if presentation.challenge.captchaParams?.puzzle != nil {
        CaptchaScreen(presentation: presentation)
      } else {
        UnsupportedScreen(presentation: presentation)
      }
    case .registration: RegistrationScreen(presentation: presentation)
    case .select, .unknown: UnsupportedScreen(presentation: presentation)
    }
  }
}

/// Shared frame: title, context line, the descriptor's error, the content, a cancel button.
struct ChallengeFrame<Content: View>: View {
  let presentation: ChallengePresentationContext
  let title: String
  let subtitle: String?
  /// Replaces the descriptor's `error.message` (screens that localize known error codes).
  var errorText: String? = nil
  @ViewBuilder let content: () -> Content
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(title).font(.title2.bold())
      if let user = presentation.flowContext.username {
        let name = presentation.flowContext.displayName ?? user
        Text(presentation.isStepUp ? l("Confirm it's you, %@", name) : l("Signing in as %@", name))
          .font(.subheadline).foregroundStyle(.secondary)
      }
      if let subtitle { Text(subtitle).font(.footnote).foregroundStyle(.secondary) }
      if let error = presentation.challenge.error {
        Label(errorText ?? error.message ?? error.code, systemImage: "exclamationmark.triangle")
          .font(.footnote).foregroundStyle(.red)
          .accessibilityIdentifier("challengeError")
        // A locked credential (spec/03 §4.17) has no attempts left to count.
        if let remaining = presentation.challenge.retry?.remaining, !presentation.challenge.isLocked {
          // spec/03 §3.3: attempts left before the realm's brute-force protection locks the account.
          Text(remaining == 1 ? l("1 attempt left") : l("%lld attempts left", remaining)).font(.footnote).foregroundStyle(.secondary)
            .accessibilityIdentifier("retryRemaining")
        }
      }
      content()
      Button(l("Cancel"), role: .cancel) { presentation.cancel() }
        .font(.footnote)
        .disabled(presentation.isSubmitting)
    }
    .padding()
    .frame(maxWidth: 480)
  }
}

struct UsernameScreen: View {
  let presentation: ChallengePresentationContext
  @State private var username = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    ChallengeFrame(presentation: presentation, title: l("Sign in"), subtitle: presentation.challenge.usernameParams?.allowEmail == true ? l("Username or email") : l("Username")) {
      TextField(l("Username"), text: $username)
        .textContentType(.username)
        .autocorrectionDisabled()
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("username")
        .onSubmit(submit)
      Button(l("Continue"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(username.isEmpty || presentation.isSubmitting)
      SavedPasswordButton(presentation: presentation)
    }
    .onAppear { if username.isEmpty, let hint = presentation.challenge.usernameParams?.hint { username = hint } }
  }

  private func submit() { presentation.submit(.username(username)) }
}

struct PasswordScreen: View {
  let presentation: ChallengePresentationContext
  @State private var password = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    ChallengeFrame(presentation: presentation, title: l("Enter your password"), subtitle: nil) {
      AutofillUsernameField(username: presentation.flowContext.username)
      SecureField(l("Password"), text: $password)
        .textContentType(.password)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("password")
        .onSubmit(submit)
      Button(l("Sign in"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(password.isEmpty || presentation.isSubmitting)
      SavedPasswordButton(presentation: presentation)
    }
  }

  private func submit() { presentation.submit(.password(password)) }
}

/// The account the password belongs to, as a read-only field with the `username` content type.
/// Keycloak asks for the username and the password on separate screens; password managers pair a
/// password with the username field on the same screen, so without it the "Save password?" prompt
/// stores a password with no account (or does not appear) and autofill cannot match the entry.
struct AutofillUsernameField: View {
  let username: String?
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    if let username {
      TextField(l("Username"), text: .constant(username))
        .textContentType(.username)
        .autocorrectionDisabled()
        .textFieldStyle(.roundedBorder)
        .foregroundStyle(.secondary)
        .allowsHitTesting(false)
        .accessibilityIdentifier("autofillUsername")
    }
  }
}

/// "Use a saved password": the system sheet of passwords saved for the app's associated domains.
struct SavedPasswordButton: View {
  let presentation: ChallengePresentationContext
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    if presentation.offersSavedPasswords {
      Button(l("Use a saved password")) { presentation.useSavedPassword() }
        .font(.footnote)
        .disabled(presentation.isSubmitting)
        .accessibilityIdentifier("useSavedPassword")
    }
  }
}

struct TOTPScreen: View {
  let presentation: ChallengePresentationContext
  @State private var code = ""
  @State private var credentialId: String?
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.totpParams
    ChallengeFrame(presentation: presentation, title: l("Authenticator code"), subtitle: l("Enter the %lld-digit code from your authenticator app.", params?.digits ?? 6)) {
      if let credentials = params?.credentials, credentials.count > 1 {
        Picker(l("Authenticator"), selection: $credentialId) {
          Text(l("Default")).tag(String?.none)
          ForEach(credentials, id: \.id) { Text($0.label).tag(String?.some($0.id)) }
        }
      }
      TextField(l("Code"), text: $code)
        .textContentType(.oneTimeCode)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("totp")
        .onSubmit(submit)
      Button(l("Verify"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(code.isEmpty || presentation.isSubmitting)
    }
  }

  private func submit() { presentation.submit(.totp(code, credentialId: credentialId)) }
}

/// `otp` (spec/03 §4.6): shows the masked destination, a resend button with the server's cooldown,
/// and a "Send me a code" button first when the server has not sent one yet (`sent: false`).
struct OTPScreen: View {
  let presentation: ChallengePresentationContext
  @State private var code = ""
  @State private var now = Date()
  @Environment(\.nativeLoginStrings) private var l
  private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

  var body: some View {
    let params = presentation.challenge.otpParams
    let sent = params?.sent ?? false
    let wait = Int(params?.resendWait(at: now).rounded(.up) ?? 0)
    let digits = params?.digits ?? 6
    let destination = params?.destinationMasked ?? (params?.channel == "sms" ? l("your phone") : l("your email address"))
    ChallengeFrame(
      presentation: presentation,
      title: params?.channel == "sms" ? l("Text message code") : l("Email code"),
      subtitle: sent ? l("We sent a %lld-digit code to %@.", digits, destination) : l("We can send a %lld-digit code to %@.", digits, destination)
    ) {
      if sent {
        TextField(l("Code"), text: $code)
          .textContentType(.oneTimeCode)
          .textFieldStyle(.roundedBorder)
          .accessibilityIdentifier("otp")
          .onSubmit(submit)
        Button(l("Verify"), action: submit)
          .buttonStyle(.borderedProminent)
          .disabled(code.isEmpty || presentation.isSubmitting)
        Button(wait > 0 ? l("Resend code in %lld s", wait) : l("Resend code")) { presentation.submit(.otpResend) }
          .disabled(wait > 0 || presentation.isSubmitting)
          .accessibilityIdentifier("otpResend")
      } else {
        Button(wait > 0 ? l("Send me a code (%lld s)", wait) : l("Send me a code")) { presentation.submit(.otpResend) }
          .buttonStyle(.borderedProminent)
          .disabled(wait > 0 || presentation.isSubmitting)
          .accessibilityIdentifier("otpSend")
      }
    }
    .onReceive(ticker) { now = $0 }
  }

  private func submit() { presentation.submit(.otp(code)) }
}

struct PasskeyScreen: View {
  let presentation: ChallengePresentationContext
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.passkeyParams
    ChallengeFrame(presentation: presentation, title: l("Sign in with a passkey"), subtitle: params?.discoverable == true ? l("Use a passkey saved on this device.") : l("Use the passkey registered for this account.")) {
      Button {
        presentation.usePasskey()
      } label: {
        Label(l("Continue with passkey"), systemImage: "person.badge.key")
      }
      .buttonStyle(.borderedProminent)
      .disabled(presentation.isSubmitting)
      .accessibilityIdentifier("usePasskey")
    }
  }
}

struct PasskeyRegistrationScreen: View {
  let presentation: ChallengePresentationContext
  @State private var label = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let challenge = presentation.challenge
    let params = challenge.passkeyRegistrationParams
    // spec/03 §4.11: a skippable registration is an offer ("Not now"), not a requirement.
    let subtitle =
      challenge.isSkippable
      ? l("Sign in faster next time: create a passkey for %@ on this device.", params?.user.name ?? l("your account"))
      : l("%@ requires a passkey for %@ before you can continue.", params?.rp.name ?? l("This service"), params?.user.name ?? l("your account"))
    ChallengeFrame(presentation: presentation, title: l("Create a passkey"), subtitle: subtitle) {
      TextField(l("Passkey name (optional)"), text: $label).textFieldStyle(.roundedBorder)
      Button {
        presentation.registerPasskey(label: label.isEmpty ? nil : label)
      } label: {
        Label(l("Create passkey"), systemImage: "person.badge.key.fill")
      }
      .buttonStyle(.borderedProminent)
      .disabled(presentation.isSubmitting)
      .accessibilityIdentifier("createPasskey")
      if challenge.isSkippable {
        Button(l("Not now")) { presentation.submit(.skip(challenge.type)) }
          .disabled(presentation.isSubmitting)
          .accessibilityIdentifier("skipChallenge")
      }
    }
  }
}

/// `recovery_code` (spec/03 §4.8): one single-use code, with the remaining count and a warning.
struct RecoveryCodeScreen: View {
  let presentation: ChallengePresentationContext
  @State private var code = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.recoveryCodeParams
    ChallengeFrame(presentation: presentation, title: l("Recovery code"), subtitle: params?.remaining.map { l("Enter one of your unused recovery codes (%lld left).", $0) } ?? l("Enter one of your unused recovery codes.")) {
      if params?.shouldWarn == true {
        Label(l("You are running low on recovery codes; generate new ones after signing in."), systemImage: "exclamationmark.circle")
          .font(.footnote).foregroundStyle(.orange)
      }
      TextField("XXXX-XXXX-XXXX", text: $code)
        #if os(iOS)
        .textInputAutocapitalization(.characters)
        #endif
        .autocorrectionDisabled()
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("recoveryCode")
        .onSubmit(submit)
      Button(l("Sign in"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(code.isEmpty || presentation.isSubmitting)
    }
  }

  private func submit() { presentation.submit(.recoveryCode(code)) }
}

/// `update_password` (spec/03 §4.12): the new password twice, with the realm's policy as hints.
struct UpdatePasswordScreen: View {
  let presentation: ChallengePresentationContext
  @State private var password = ""
  @State private var confirm = ""
  /// "Sign out of other devices" (spec/21 D5); `nil` until seeded from the server's suggested default.
  @State private var logoutOtherSessions: Bool?
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.updatePasswordParams
    // A skippable password change is one the app asked for (spec/21): the user chose it and may cancel.
    let requested = presentation.challenge.isSkippable
    ChallengeFrame(
      presentation: presentation,
      title: l("Choose a new password"),
      subtitle: requested ? l("Enter a new password for your account.") : l("Your password must be updated before you can continue.")
    ) {
      AutofillUsernameField(username: presentation.flowContext.username)
      SecureField(l("New password"), text: $password)
        .textContentType(.newPassword)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("newPassword")
      SecureField(l("Confirm new password"), text: $confirm)
        .textContentType(.newPassword)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("newPasswordConfirm")
        .onSubmit(submit)
      if let hints = params?.hints, !hints.isEmpty {
        VStack(alignment: .leading, spacing: 2) {
          ForEach(hints, id: \.self) { Text("• \($0)").font(.footnote).foregroundStyle(.secondary) }
        }
      }
      if !confirm.isEmpty, confirm != password {
        Text(l("Passwords do not match")).font(.footnote).foregroundStyle(.red)
      }
      if let suggested = params?.logoutOtherSessions {
        Toggle(l("Sign out of other devices"), isOn: Binding(get: { logoutOtherSessions ?? suggested }, set: { logoutOtherSessions = $0 }))
          .font(.callout)
          .accessibilityIdentifier("logoutOtherSessions")
      }
      Button(l("Update password"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(password.isEmpty || confirm != password || presentation.isSubmitting)
        .accessibilityIdentifier("updatePassword")
      if requested {
        Button(l("Cancel")) { presentation.submit(.skip(presentation.challenge.type)) }
          .disabled(presentation.isSubmitting)
          .accessibilityIdentifier("cancelUpdatePassword")
      }
    }
  }

  private func submit() {
    let logout = presentation.challenge.updatePasswordParams?.logoutOtherSessions.map { logoutOtherSessions ?? $0 }
    presentation.submit(.updatePassword(password, confirm: confirm, logoutOtherSessions: logout))
  }
}

/// `registration` (spec/22 phase 3): the realm's user-profile fields, then the password twice; the
/// server's field errors under each field.
struct RegistrationScreen: View {
  let presentation: ChallengePresentationContext
  @State private var values: [String: String] = [:]
  @State private var password = ""
  @State private var confirm = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.registrationParams
    let attributes = params?.attributes ?? []
    let errors = params?.fieldErrors ?? [:]
    let missing = attributes.contains { $0.required && (values[$0.name] ?? "").trimmingCharacters(in: .whitespaces).isEmpty }
    ChallengeFrame(presentation: presentation, title: l("Create your account"), subtitle: nil, errorText: errors.isEmpty ? nil : l("Some fields need attention.")) {
      ForEach(attributes, id: \.name) { attribute in
        VStack(alignment: .leading, spacing: 4) {
          TextField(attribute.displayName, text: binding(attribute))
            .modifier(RegistrationFieldTraits(attribute: attribute))
            .autocorrectionDisabled()
            .textFieldStyle(.roundedBorder)
            .accessibilityIdentifier("registration_\(attribute.name)")
          ForEach(errors[attribute.name] ?? [], id: \.self) { Text($0).font(.footnote).foregroundStyle(.red) }
        }
      }
      SecureField(l("Password"), text: $password)
        .textContentType(.newPassword)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("registration_password")
      ForEach(errors["password"] ?? [], id: \.self) { Text($0).font(.footnote).foregroundStyle(.red) }
      SecureField(l("Confirm password"), text: $confirm)
        .textContentType(.newPassword)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("registration_passwordConfirm")
      if !confirm.isEmpty, confirm != password {
        Text(l("Passwords do not match")).font(.footnote).foregroundStyle(.red)
      }
      Button(l("Create account"), action: submit)
        .buttonStyle(.borderedProminent)
        .disabled(missing || password.isEmpty || confirm != password || presentation.isSubmitting)
        .accessibilityIdentifier("createAccount")
    }
  }

  private func binding(_ attribute: RegistrationParams.Attribute) -> Binding<String> {
    Binding(get: { values[attribute.name] ?? attribute.defaultValue ?? "" }, set: { values[attribute.name] = $0 })
  }

  private func submit() {
    let attributes = presentation.challenge.registrationParams?.attributes ?? []
    var answer: [String: [String]] = [:]
    for attribute in attributes {
      answer[attribute.name] = [(values[attribute.name] ?? attribute.defaultValue ?? "").trimmingCharacters(in: .whitespaces)]
    }
    presentation.submit(.registration(attributes: answer, password: password, confirm: confirm))
  }

}

/// Keyboard, capitalization and AutoFill hints for a user-profile field (iOS only).
private struct RegistrationFieldTraits: ViewModifier {
  let attribute: RegistrationParams.Attribute

  func body(content: Content) -> some View {
    #if os(iOS)
    let email = attribute.name == "email" || attribute.inputType == "html5-email"
    content
      .textContentType(contentType)
      .keyboardType(email ? .emailAddress : attribute.inputType == "html5-tel" ? .phonePad : .default)
      .textInputAutocapitalization(email || attribute.name == "username" ? .never : .words)
    #else
    content
    #endif
  }

  #if os(iOS)
  private var contentType: UITextContentType? {
    switch attribute.name {
    case "username": .username
    case "email": .emailAddress
    case "firstName": .givenName
    case "lastName": .familyName
    case "phoneNumber": .telephoneNumber
    default: nil
    }
  }
  #endif
}

/// `verify_email` (spec/03 §4.13): the code sent to the masked address, with resend and cooldown.
struct VerifyEmailScreen: View {
  let presentation: ChallengePresentationContext
  @State private var code = ""
  @State private var now = Date()
  @Environment(\.nativeLoginStrings) private var l
  private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

  var body: some View {
    let params = presentation.challenge.verifyEmailParams
    let sent = params?.sent ?? false
    let wait = Int(params?.resendWait(at: now).rounded(.up) ?? 0)
    let digits = params?.digits ?? 6
    let destination = params?.emailMasked ?? l("your email address")
    ChallengeFrame(
      presentation: presentation,
      title: l("Verify your email"),
      subtitle: sent ? l("We sent a %lld-digit code to %@.", digits, destination) : l("We need to send a %lld-digit code to %@.", digits, destination)
    ) {
      if sent {
        TextField(l("Code"), text: $code)
          .textContentType(.oneTimeCode)
          .textFieldStyle(.roundedBorder)
          .accessibilityIdentifier("verifyEmailCode")
          .onSubmit(submit)
        Button(l("Verify"), action: submit)
          .buttonStyle(.borderedProminent)
          .disabled(code.isEmpty || presentation.isSubmitting)
      }
      Button(sent ? (wait > 0 ? l("Resend code in %lld s", wait) : l("Resend code")) : (wait > 0 ? l("Send a code (%lld s)", wait) : l("Send a code"))) { presentation.submit(.verifyEmailResend) }
        .disabled(wait > 0 || presentation.isSubmitting)
        .accessibilityIdentifier("verifyEmailResend")
    }
    .onReceive(ticker) { now = $0 }
  }

  private func submit() { presentation.submit(.verifyEmail(code: code)) }
}

/// `terms` (spec/03 §4.14): the text and/or a link, then accept or decline (decline ends the login).
struct TermsScreen: View {
  let presentation: ChallengePresentationContext
  @Environment(\.openURL) private var openURL
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let params = presentation.challenge.termsParams
    ChallengeFrame(presentation: presentation, title: l("Terms and conditions"), subtitle: params?.version.map { l("Version %@", $0) }) {
      if let text = params?.text {
        ScrollView { Text(text).font(.footnote).frame(maxWidth: .infinity, alignment: .leading) }
          .frame(maxHeight: 220)
          .accessibilityIdentifier("termsText")
      }
      if let url = params?.url {
        Button(l("Read the full terms")) { openURL(url) }.font(.footnote)
      }
      Button(l("Accept")) { presentation.submit(.terms(accepted: true)) }
        .buttonStyle(.borderedProminent)
        .disabled(presentation.isSubmitting)
        .accessibilityIdentifier("acceptTerms")
      Button(l("Decline"), role: .destructive) { presentation.submit(.terms(accepted: false)) }
        .disabled(presentation.isSubmitting)
        .accessibilityIdentifier("declineTerms")
    }
  }
}

/// `pin` (spec/03 §4.17): one slot per digit, a numeric keypad, masked entry. Submits when every
/// slot is filled. A `credential_locked` descriptor replaces the keypad with an explanation: the
/// PIN must be reset (on the web or by an administrator), so only cancel (or another way) is left.
struct PinScreen: View {
  let presentation: ChallengePresentationContext
  @State private var pin = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let challenge = presentation.challenge
    let length = challenge.pinParams?.length ?? 4
    if challenge.isLocked {
      ChallengeFrame(presentation: presentation, title: l("PIN locked"), subtitle: nil, errorText: l("Too many incorrect PINs.")) {
        Label(l("Your PIN is locked. Reset it on the web or ask your administrator, then sign in again."), systemImage: "lock.fill")
          .font(.footnote)
          .accessibilityIdentifier("pinLocked")
      }
    } else {
      ChallengeFrame(presentation: presentation, title: l("Enter your PIN"), subtitle: l("Enter your %lld-digit PIN.", length), errorText: Self.errorText(challenge.error, l)) {
        PinSlots(length: length, filled: pin.count)
        PinKeypad(enabled: !presentation.isSubmitting) { digit in
          guard pin.count < length else { return }
          pin.append(digit)
          if pin.count == length { submit() }
        } onDelete: {
          if !pin.isEmpty { pin.removeLast() }
        }
      }
    }
  }

  private func submit() {
    let value = pin
    pin = ""
    presentation.submit(.pin(value))
  }

  nonisolated static func errorText(_ error: ChallengeError?, _ l: NativeLoginStrings) -> String? {
    switch error?.code {
    case ChallengeError.Code.invalidCredential?: l("Incorrect PIN")
    case ChallengeError.Code.missingCredential?: l("Enter your PIN.")
    default: nil
    }
  }
}

/// `pin_setup` (spec/03 §4.18): the new PIN, then the same PIN again; a local mismatch starts over
/// without a round trip. The server's `pin_mismatch`, `invalid_format` and `weak_pin` are shown
/// above the slots.
struct PinSetupScreen: View {
  let presentation: ChallengePresentationContext
  @State private var pin = ""
  @State private var confirm = ""
  @State private var confirming = false
  @State private var localMismatch = false
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let challenge = presentation.challenge
    let length = challenge.pinSetupParams?.length ?? 4
    let entered = confirming ? confirm : pin
    ChallengeFrame(
      presentation: presentation,
      title: confirming ? l("Confirm your PIN") : l("Choose a PIN"),
      subtitle: confirming ? l("Enter the same %lld digits again.", length) : l("Choose a %lld-digit PIN. Avoid easy sequences like 1234 or 1111.", length),
      errorText: Self.errorText(challenge.error, length: length, l)
    ) {
      if localMismatch {
        Text(l("The PINs do not match. Try again.")).font(.footnote).foregroundStyle(.red)
          .accessibilityIdentifier("pinMismatch")
      }
      PinSlots(length: length, filled: entered.count)
      PinKeypad(enabled: !presentation.isSubmitting) { digit in
        if confirming {
          guard confirm.count < length else { return }
          confirm.append(digit)
          if confirm.count == length { finish() }
        } else {
          guard pin.count < length else { return }
          pin.append(digit)
          if pin.count == length {
            localMismatch = false
            confirming = true
          }
        }
      } onDelete: {
        if confirming {
          if confirm.isEmpty { confirming = false; pin = "" } else { confirm.removeLast() }
        } else if !pin.isEmpty {
          pin.removeLast()
        }
      }
      if challenge.isSkippable {
        Button(l("Not now")) { presentation.submit(.skip(challenge.type)) }
          .disabled(presentation.isSubmitting)
          .accessibilityIdentifier("skipChallenge")
      }
    }
  }

  private func finish() {
    let (first, second) = (pin, confirm)
    pin = ""
    confirm = ""
    confirming = false
    guard first == second else {
      localMismatch = true
      return
    }
    presentation.submit(.pinSetup(pin: first, confirm: second))
  }

  nonisolated static func errorText(_ error: ChallengeError?, length: Int, _ l: NativeLoginStrings) -> String? {
    switch error?.code {
    case ChallengeError.Code.pinMismatch?: l("The PINs do not match. Try again.")
    case ChallengeError.Code.weakPin?: l("This PIN is too easy to guess. Choose another one.")
    case ChallengeError.Code.invalidFormat?: l("The PIN must be exactly %lld digits.", length)
    case ChallengeError.Code.missingCredential?: l("Enter your PIN.")
    default: nil
    }
  }
}

/// `organization_select` (spec/03 §4.20): the user's organizations (display name, falling back to
/// the name), the active one preselected, and Continue to answer. The server's `invalid_organization`
/// and `missing_credential` are shown above the list.
struct OrganizationSelectScreen: View {
  let presentation: ChallengePresentationContext
  @State private var selection: String?
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let challenge = presentation.challenge
    let params = challenge.organizationSelectParams
    let organizations = params?.organizations ?? []
    let selected = selection ?? params?.activeId
    ChallengeFrame(presentation: presentation, title: l("Choose an organization"), subtitle: l("Select the organization to sign in to."), errorText: Self.errorText(challenge.error, l)) {
      VStack(spacing: 8) {
        ForEach(organizations) { organization in
          Button { selection = organization.id } label: {
            HStack {
              Text(organization.label).frame(maxWidth: .infinity, alignment: .leading)
              Image(systemName: organization.id == selected ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(organization.id == selected ? Color.accentColor : Color.secondary)
            }
            .contentShape(Rectangle())
          }
          .buttonStyle(.bordered)
          .accessibilityAddTraits(organization.id == selected ? .isSelected : [])
          .accessibilityIdentifier("organization-\(organization.id)")
        }
      }
      .disabled(presentation.isSubmitting)
      Button(l("Continue")) {
        if let selected { presentation.submit(.organizationSelect(organizationId: selected)) }
      }
      .buttonStyle(.borderedProminent)
      .disabled(presentation.isSubmitting || selected == nil)
      .accessibilityIdentifier("selectOrganization")
    }
  }

  nonisolated static func errorText(_ error: ChallengeError?, _ l: NativeLoginStrings) -> String? {
    switch error?.code {
    case ChallengeError.Code.invalidOrganization?: l("You are not a member of that organization. Choose another one.")
    case ChallengeError.Code.missingCredential?: l("Choose an organization.")
    default: nil
    }
  }
}

/// One slot per digit; filled slots show a dot, never the digit.
struct PinSlots: View {
  let length: Int
  let filled: Int
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    HStack(spacing: 12) {
      ForEach(0..<length, id: \.self) { index in
        Circle()
          .strokeBorder(Color.secondary, lineWidth: 1.5)
          .background(Circle().fill(index < filled ? Color.primary : Color.clear))
          .frame(width: 16, height: 16)
      }
    }
    .frame(maxWidth: .infinity)
    .padding(.vertical, 8)
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(l("%lld of %lld digits entered", filled, length))
    .accessibilityIdentifier("pinSlots")
  }
}

/// A 3×4 numeric keypad (1–9, 0, delete): the same on every platform and never a system keyboard
/// with autofill or suggestions.
struct PinKeypad: View {
  let enabled: Bool
  let onDigit: (Character) -> Void
  let onDelete: () -> Void
  @Environment(\.nativeLoginStrings) private var l

  private let rows: [[Character?]] = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], [nil, "0", "⌫"]]

  var body: some View {
    Grid(horizontalSpacing: 12, verticalSpacing: 12) {
      ForEach(rows.indices, id: \.self) { row in
        GridRow {
          ForEach(rows[row].indices, id: \.self) { column in
            key(rows[row][column])
          }
        }
      }
    }
    .frame(maxWidth: .infinity)
    .disabled(!enabled)
  }

  @ViewBuilder private func key(_ value: Character?) -> some View {
    switch value {
    case nil:
      Color.clear.frame(width: 64, height: 48)
    case "⌫"?:
      Button(action: onDelete) {
        Image(systemName: "delete.left").frame(width: 64, height: 48)
      }
      .buttonStyle(.bordered)
      .accessibilityLabel(l("Delete"))
      .accessibilityIdentifier("pinDelete")
    case let digit?:
      Button { onDigit(digit) } label: {
        Text(String(digit)).font(.title2.monospacedDigit()).frame(width: 64, height: 48)
      }
      .buttonStyle(.bordered)
      .accessibilityIdentifier("pinKey-\(digit)")
    }
  }
}

struct UnsupportedScreen: View {
  let presentation: ChallengePresentationContext
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    ChallengeFrame(presentation: presentation, title: l("Update required"), subtitle: l("This version of the app cannot handle the '%@' sign-in method. Update the app or sign in on the web.", presentation.challenge.type.wire)) {
      EmptyView()
    }
  }
}

/// The default "Try another way" list under a screen.
struct DefaultChallengeChooser: View {
  let context: ChallengeChooserContext
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Text(l("Try another way")).font(.footnote).foregroundStyle(.secondary)
      ForEach(context.alternatives.filter { $0.type.isSupported }) { challenge in
        Button(DefaultChallengeChooser.title(for: challenge, strings: l)) { context.select(challenge) }
          .font(.footnote)
          .accessibilityIdentifier("switchTo-\(challenge.type.wire)")
      }
    }
    .padding(.horizontal)
    .padding(.bottom)
    .frame(maxWidth: 480, alignment: .leading)
  }

  static func title(for challenge: Challenge, strings l: NativeLoginStrings) -> String {
    switch challenge.type {
    case .passkey: l("Use a passkey")
    case .password: l("Use your password")
    case .totp: l("Use an authenticator app")
    case .otp: challenge.otpParams?.channel == "sms" ? l("Text me a code") : l("Email me a code")
    case .recoveryCode: l("Use a recovery code")
    case .push: l("Approve on your phone")
    case .pin: l("Use your PIN")
    case .magicLink: l("Email me a sign-in link")
    default: challenge.label ?? challenge.type.wire
    }
  }
}

/// `push` (spec/03 §4.7): sends the push when the user asks (or shows the one already sent), shows
/// the number for number match, and polls every `poll_interval` seconds until the device answers.
struct PushScreen: View {
  let presentation: ChallengePresentationContext
  @State private var now = Date()
  @Environment(\.nativeLoginStrings) private var l
  private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

  var body: some View {
    let params = presentation.challenge.pushParams
    let sent = params?.sent ?? false
    let wait = Int(params?.resendWait(at: now).rounded(.up) ?? 0)
    let device = params?.devices.first ?? l("your phone")
    ChallengeFrame(
      presentation: presentation,
      title: l("Approve on your phone"),
      subtitle: sent ? l("We sent a sign-in request to %@. Approve it there to continue.", device) : l("We can send a sign-in request to %@.", device)
    ) {
      if sent {
        if let number = params?.userVerificationNumber {
          VStack(spacing: 4) {
            Text(l("Choose this number on your phone")).font(.footnote).foregroundStyle(.secondary)
            Text(number).font(.system(size: 44, weight: .bold, design: .rounded)).accessibilityIdentifier("pushNumber")
          }
          .frame(maxWidth: .infinity)
        }
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(l("Waiting for your approval…")).font(.footnote).foregroundStyle(.secondary).accessibilityIdentifier("pushWaiting")
        }
        Button(l("Check now")) { presentation.submit(.pushPoll) }
          .disabled(presentation.isSubmitting)
          .accessibilityIdentifier("pushPoll")
      } else {
        Button(wait > 0 ? l("Send request (%lld s)", wait) : l("Send request")) { presentation.submit(.pushResend) }
          .buttonStyle(.borderedProminent)
          .disabled(wait > 0 || presentation.isSubmitting)
          .accessibilityIdentifier("pushSend")
      }
    }
    .onReceive(ticker) { now = $0 }
    .task(id: params?.cid) {
      // Poll while the challenge is pending; the server advances on `approved` (spec/03 §4.7).
      guard let params, params.isPending else { return }
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(params.pollInterval))
        guard !Task.isCancelled, !presentation.isSubmitting else { continue }
        presentation.submit(.pushPoll)
      }
    }
  }
}

/// `captcha` (spec/03 §4.22): the model solves the ALTCHA puzzle by itself and submits it, usually
/// within a fraction of a second; meanwhile this shows "Verifying you're not a bot…". A refused
/// answer (`invalid_captcha`, `expired`, `missing_credential`) comes with a fresh puzzle, which is
/// solved again; when this device cannot solve it (`captcha_failed`) "Try again" restarts it.
struct CaptchaScreen: View {
  let presentation: ChallengePresentationContext
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let busy = presentation.isVerifying || presentation.isSubmitting
    ChallengeFrame(presentation: presentation, title: l("Security check"), subtitle: nil, errorText: Self.errorText(presentation.challenge.error, l)) {
      if busy {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(l("Verifying you’re not a bot…")).font(.footnote).foregroundStyle(.secondary).accessibilityIdentifier("captchaVerifying")
        }
      } else {
        Button(l("Try again")) { presentation.solveCaptcha() }
          .buttonStyle(.borderedProminent)
          .accessibilityIdentifier("captchaRetry")
      }
    }
  }

  nonisolated static func errorText(_ error: ChallengeError?, _ l: NativeLoginStrings) -> String? {
    switch error?.code {
    case ChallengeError.Code.invalidCaptcha?, ChallengeError.Code.missingCredential?: l("The check did not pass. Trying again…")
    case ChallengeError.Code.expired?: l("The check expired. Trying again…")
    default: nil
    }
  }
}

/// `magic_link` (spec/03 §4.21): sends the link when the user asks (or shows the one already sent),
/// then waits while it polls every `poll_interval` seconds; opening the link on any device signs the
/// user in here. "Send another link" follows the server's `resend_allowed_at`; `expired` and
/// `resend_too_soon` are shown localized.
struct MagicLinkScreen: View {
  let presentation: ChallengePresentationContext
  @State private var now = Date()
  @Environment(\.nativeLoginStrings) private var l
  private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

  /// Restarts the poll after every round trip, so each wait uses the latest challenge and interval.
  private struct PollKey: Equatable {
    let challenge: Challenge
    let isSubmitting: Bool
  }

  var body: some View {
    let challenge = presentation.challenge
    let params = challenge.magicLinkParams
    let pending = params?.isPending ?? false
    let wait = Int(params?.resendWait(at: now).rounded(.up) ?? 0)
    ChallengeFrame(presentation: presentation, title: l("Sign in with a link"), subtitle: Self.subtitle(params, l), errorText: Self.errorText(challenge.error, l)) {
      if pending {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(l("Waiting for you to open the link…")).font(.footnote).foregroundStyle(.secondary).accessibilityIdentifier("magicLinkWaiting")
        }
        Button(l("Check now")) { presentation.submit(.magicLinkPoll) }
          .disabled(presentation.isSubmitting)
          .accessibilityIdentifier("magicLinkPoll")
      }
      if pending {
        sendButton(pending: true, wait: wait).buttonStyle(.bordered)
      } else {
        sendButton(pending: false, wait: wait).buttonStyle(.borderedProminent)
      }
    }
    .onReceive(ticker) { now = $0 }
    .task(id: PollKey(challenge: challenge, isSubmitting: presentation.isSubmitting)) {
      // One poll per round trip while the link is pending; the server advances once it was opened,
      // and answers `expired` (sent: false) after expires_at, which ends the polling.
      guard !presentation.isSubmitting, let params, params.isPending else { return }
      try? await Task.sleep(for: .seconds(params.pollInterval))
      guard !Task.isCancelled else { return }
      presentation.submit(.magicLinkPoll)
    }
  }

  private func sendButton(pending: Bool, wait: Int) -> some View {
    Button(Self.sendTitle(pending: pending, wait: wait, l)) { presentation.submit(.magicLinkSend) }
      .disabled(wait > 0 || presentation.isSubmitting)
      .accessibilityIdentifier("magicLinkSend")
  }

  nonisolated static func subtitle(_ params: MagicLinkParams?, _ l: NativeLoginStrings) -> String {
    let destination = params?.emailMasked ?? l("your email address")
    return params?.isPending == true
      ? l("We emailed a sign-in link to %@. Open it on any device to continue here.", destination)
      : l("We can email a sign-in link to %@.", destination)
  }

  nonisolated static func sendTitle(pending: Bool, wait: Int, _ l: NativeLoginStrings) -> String {
    if wait > 0 { return l("Send another link in %lld s", wait) }
    return pending ? l("Send another link") : l("Email me a link")
  }

  nonisolated static func errorText(_ error: ChallengeError?, _ l: NativeLoginStrings) -> String? {
    switch error?.code {
    case ChallengeError.Code.expired?: l("The link expired. Send a new one.")
    case ChallengeError.Code.resendTooSoon?: l("Wait a moment before asking for another link.")
    default: nil
    }
  }
}

/// `push_enrollment` (spec/03 §4.15): enrols this device with the SDK's DPoP key. The default
/// screen enrols without a push provider (`none`: the app pulls its approvals); an app that has
/// an APNs token replaces the screen or calls `enrolPush(deviceLabel:pushProviderType:pushProviderId:)`.
struct PushEnrollmentScreen: View {
  let presentation: ChallengePresentationContext
  @State private var label = ""
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    let client = presentation.flowContext.clientName ?? l("This service")
    ChallengeFrame(presentation: presentation, title: l("Set up sign-in approvals"), subtitle: l("%@ asks you to enrol this device so you can approve sign-ins from here.", client)) {
      TextField(l("Device name (optional)"), text: $label)
        .textFieldStyle(.roundedBorder)
        .accessibilityIdentifier("pushDeviceLabel")
      Button(l("Enrol this device")) {
        presentation.enrolPush(deviceLabel: label.isEmpty ? l("This device") : label)
      }
      .buttonStyle(.borderedProminent)
      .disabled(presentation.isSubmitting)
      .accessibilityIdentifier("pushEnrol")
    }
  }
}

/// `redirect_to_web` (spec/03 §3.4): explains and opens the system browser.
struct RedirectToWebScreen: View {
  let request: RedirectToWebRequest
  let isSubmitting: Bool
  let message: String?
  let open: () -> Void
  let cancel: () -> Void
  @Environment(\.nativeLoginStrings) private var l

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(l("Continue in your browser")).font(.title2.bold())
      Text(explanation).font(.footnote).foregroundStyle(.secondary)
      if let message { Text(message).font(.footnote).foregroundStyle(.red) }
      Button(l("Open browser"), action: open)
        .buttonStyle(.borderedProminent)
        .disabled(isSubmitting)
        .accessibilityIdentifier("openBrowser")
      Button(l("Cancel"), role: .cancel, action: cancel).font(.footnote)
    }
    .padding()
    .frame(maxWidth: 480)
  }

  private var explanation: String {
    if let reason = request.reason, reason.hasPrefix("required_action:") {
      let action = reason.dropFirst("required_action:".count).replacingOccurrences(of: "_", with: " ").lowercased()
      return l("Your account needs attention (%@). Finish it on the web, then you will be returned here.", action)
    }
    return request.errorDescription ?? l("This sign-in has to be completed on the web.")
  }
}

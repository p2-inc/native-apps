import KeycloakNativeCore
import KeycloakNativePush
import Observation
import SwiftUI

/// State behind `NativeLoginView`: drives the flow, picks the screen, runs platform ceremonies.
@MainActor
@Observable
final class NativeLoginModel {
  enum Phase {
    case starting
    case challenge([Challenge], FlowContext, selected: Challenge)
    case redirectToWeb(RedirectToWebRequest)
    case finished
  }

  private(set) var phase: Phase = .starting
  private(set) var isSubmitting = false
  /// A user-facing error that is not attached to a challenge (network, passkey failure…).
  private(set) var message: String?
  /// `true` while a `captcha` puzzle is being solved (spec/03 §4.22): the screen shows a short
  /// "Verifying…" status; the answer is submitted as soon as the number is found.
  private(set) var isVerifying = false

  private let kc: KeycloakNative
  private let flow: NativeLoginFlow
  private let autoSelectPasskey: Bool
  let offersSavedPasswords: Bool
  private let onResult: @MainActor (NativeLoginResult) -> Void
  private var started = false
  private var done = false
  /// The password of a saved password picked on the `username` step, answered once to the
  /// `password` challenge that follows (and dropped if none does).
  private var pendingSavedPassword: String?
  /// The running captcha search and its generation, so a finished search does not clear the state
  /// of the one started for the fresh puzzle of the next set.
  private var captchaTask: Task<Void, Never>?
  private var captchaGeneration = 0

  init(kc: KeycloakNative, flow: NativeLoginFlow, autoSelectPasskey: Bool, offersSavedPasswords: Bool = true, onResult: @escaping @MainActor (NativeLoginResult) -> Void) {
    self.kc = kc
    self.flow = flow
    self.autoSelectPasskey = autoSelectPasskey
    self.offersSavedPasswords = offersSavedPasswords
    self.onResult = onResult
  }

  func startIfNeeded() async {
    guard !started else { return }
    started = true
    await perform { try await self.flow.start() }
  }

  func submit(_ answer: ChallengeAnswer, to challenge: Challenge) {
    Task { await perform { try await self.flow.respond(answer, to: challenge) } }
  }

  func usePasskey(_ challenge: Challenge, preferImmediatelyAvailable: Bool) {
    guard let params = challenge.passkeyParams else { return }
    Task {
      await perform {
        let assertion = try await self.kc.passkeys().assert(params, preferImmediatelyAvailableCredentials: preferImmediatelyAvailable)
        return try await self.flow.respond(.passkey(assertion), to: challenge)
      }
    }
  }

  /// Shows the saved-password sheet. On the `username` step the picked username is answered and
  /// its password is kept for the `password` challenge that follows; on the `password` step the
  /// password is answered directly.
  func useSavedPassword(_ challenge: Challenge) {
    Task {
      await perform {
        let saved = try await self.kc.pickSavedPassword()
        if challenge.type == .password {
          return try await self.flow.respond(.password(saved.password), to: challenge)
        }
        self.pendingSavedPassword = saved.password
        return try await self.flow.respond(.username(saved.username), to: challenge)
      }
    }
  }

  func registerPasskey(_ challenge: Challenge, label: String?) {
    guard let params = challenge.passkeyRegistrationParams else { return }
    Task {
      await perform {
        let attestation = try await self.kc.passkeys().register(params)
        return try await self.flow.respond(.passkeyRegistration(attestation, label: label), to: challenge)
      }
    }
  }

  /// `push_enrollment` (spec/03 §4.15): the device JWT is built by `KeycloakNativePush` with the
  /// DPoP key and stored once the server moved on from the challenge.
  func enrolPush(_ challenge: Challenge, deviceLabel: String, pushProviderType: String, pushProviderId: String?) {
    guard let params = challenge.pushEnrollmentParams else { return }
    Task {
      await perform {
        let push = self.kc.push()
        let prepared = try await push.prepareEnrollment(for: params, deviceLabel: deviceLabel, pushProviderType: pushProviderType, pushProviderId: pushProviderId)
        let step = try await self.flow.respond(prepared.answer, to: challenge)
        if step.challenges?.first(where: { $0.type == .pushEnrollment && $0.error != nil }) == nil {
          try push.commit(prepared)
        }
        return step
      }
    }
  }

  /// `captcha` (spec/03 §4.22): solves the puzzle off the main actor and submits it, with
  /// `isVerifying` on meanwhile. Called by itself for every captcha set (also the fresh puzzle
  /// after `invalid_captcha` / `expired`); the screen calls it again after `captcha_failed`.
  func solveCaptcha(_ challenge: Challenge) {
    guard !done, challenge.type == .captcha else { return }
    captchaTask?.cancel()
    captchaGeneration += 1
    let generation = captchaGeneration
    isVerifying = true
    message = nil
    captchaTask = Task {
      await perform { try await self.flow.solveCaptcha(challenge) }
      if generation == self.captchaGeneration {
        self.captchaTask = nil
        self.isVerifying = false
      }
    }
  }

  func openBrowser() {
    guard case .redirectToWeb(let request) = phase else { return }
    Task {
      await perform {
        let credentials = try await self.kc.webFallback().complete(request, flow: self.flow)
        return .authorized(credentials)
      }
    }
  }

  func select(_ challenge: Challenge) {
    guard case .challenge(let challenges, let context, _) = phase, challenges.contains(where: { $0.id == challenge.id }) else { return }
    message = nil
    phase = .challenge(challenges, context, selected: challenge)
  }

  func cancel() {
    guard !done else { return }
    done = true
    stopCaptcha()
    Task {
      await flow.cancel()
      phase = .finished
      onResult(.cancelled)
    }
  }

  // MARK: -

  private func perform(_ body: @escaping () async throws -> FlowStep) async {
    guard !done else { return }
    isSubmitting = true
    message = nil
    defer { isSubmitting = false }
    do {
      apply(try await body())
    } catch let error as NativeAuthError {
      pendingSavedPassword = nil
      switch error.code {
      case NativeAuthError.Code.passkeyCancelled, NativeAuthError.Code.webFallbackCancelled, NativeAuthError.Code.savedPasswordCancelled:
        // Not a flow failure: the set stays, the user may pick another way (spec/12 D4).
        message = nil
      case NativeAuthError.Code.passkeyFailed, NativeAuthError.Code.passkeyUnavailable, NativeAuthError.Code.rpIdMismatch,
        NativeAuthError.Code.networkError, NativeAuthError.Code.webFallbackFailed, NativeAuthError.Code.savedPasswordUnavailable,
        NativeAuthError.Code.captchaFailed:
        message = error.errorDescription ?? error.code
      default:
        // Terminal (invalid_session, access_denied, a captcha's slow_down, …): the flow is over.
        done = true
        stopCaptcha()
        phase = .finished
        onResult(.failed(error))
      }
    } catch is CancellationError {
      // A captcha search stopped by cancel() or replaced by another one: nothing was sent.
      pendingSavedPassword = nil
    } catch {
      pendingSavedPassword = nil
      message = String(describing: error)
    }
  }

  private func stopCaptcha() {
    captchaTask?.cancel()
    captchaTask = nil
    captchaGeneration += 1
    isVerifying = false
  }

  private func apply(_ step: FlowStep) {
    switch step {
    case .challenges(let challenges, let context):
      if let password = pendingSavedPassword {
        pendingSavedPassword = nil
        if let challenge = challenges.first(where: { $0.type == .password && $0.error == nil }) {
          phase = .challenge(challenges, context, selected: challenge)
          submit(.password(password), to: challenge)
          return
        }
      }
      let selected = pick(from: challenges, previous: currentSelection)
      phase = .challenge(challenges, context, selected: selected)
      // A puzzle, also the fresh one after a refused answer: solve it and continue. The server caps
      // the puzzles of one login, so a solver that keeps failing ends in access_denied, not a loop.
      if selected.type == .captcha, selected.captchaParams?.puzzle != nil {
        solveCaptcha(selected)
        return
      }
      if autoSelectPasskey, selected.type == .passkey, selected.error == nil, !isStepUpAfterPasskeyFailure(selected) {
        usePasskey(selected, preferImmediatelyAvailable: false)
      }
    case .authorized(let credentials):
      done = true
      stopCaptcha()
      phase = .finished
      onResult(.authorized(credentials))
    case .redirectToWeb(let request):
      phase = .redirectToWeb(request)
    }
  }

  private var currentSelection: Challenge? {
    if case .challenge(_, _, let selected) = phase { return selected }
    return nil
  }

  /// The entry to show: the one that just failed (it carries `error`), else the previously shown
  /// type when it is still offered, else the first supported entry (server order = flow order).
  private func pick(from challenges: [Challenge], previous: Challenge?) -> Challenge {
    if let failed = challenges.first(where: { $0.error != nil && $0.type.isSupported }) { return failed }
    if let previous, let same = challenges.first(where: { $0.type == previous.type && $0.type.isSupported }) { return same }
    return challenges.first(where: { $0.type.isSupported }) ?? challenges[0]
  }

  private func isStepUpAfterPasskeyFailure(_ challenge: Challenge) -> Bool { false }
}

# 23 — Crypto agility and post-quantum readiness

**Status:** decided (4 December 2026). §1 and §5 record the decisions; D8 shipped in 0.6.0 (#66). The rest is not implemented yet.
**Audience:** implementers of the SDKs and the Keycloak extensions, and deployers who need to answer "what cryptography does this use, and what is the plan?"

The trigger is NSA's Cybersecurity Advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, December 2026). Its first step is an inventory of where cryptography is used, recording the algorithms for key establishment, signatures and certificates, and flagging anything outside CNSA 2.0 or CNSA 1.0, naming "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" explicitly. Its later steps are TLS 1.3 with post-quantum hybrid key exchange (RFC 10024), roots of trust on RSA 3072 or P-384, and replacing or reissuing certificates and credentials that rely on deprecated algorithms. Its appendix lists CNSA 2.0 (AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512) and the CNSA 1.0 interim set (AES-256, P-384 ECDH/ECDSA, SHA-384, RSA and DH at 3072 bits or more).

Filippo Valsorda's commentary on the advisory ([words.filippo.io/nsa-advisory](https://words.filippo.io/nsa-advisory/)) reads it as making 256-bit elliptic curves (P-256, X25519, Ed25519) the concern, and as moving post-quantum authentication "from a later thing to a now thing". We cite it as one practitioner's reading, not as a source of requirements; the requirements below come from the advisory and the CNSA tables.

CNSA is written for national security systems. Most deployments of this project are not one, but the advisory is what procurement and security reviews will now ask about, and the work it asks for (an inventory, no hard-coded algorithms, a path to ML-DSA) is worth doing anyway. One point frames the whole plan: **no elliptic curve is post-quantum**. Moving from P-256 to P-384 satisfies CNSA 1.0 and adds classical margin; a cryptographically relevant quantum computer breaks both. The durable goal is agility, so that ML-DSA can replace ECDSA by configuration and a release, not by a protocol change.

## 1. Decisions

| # | Decision | Why |
| --- | --- | --- |
| D1 | No SDK or extension hard-codes a signature algorithm where the protocol lets the parties negotiate. DPoP keys follow the server's `dpop_signing_alg_values_supported` and a deployer-set preference list; passkey algorithms follow the realm's WebAuthn policy; token signature checks, if the SDKs ever add them, follow the JWKS `alg`, never a pinned value. | Algorithm agility is what lets ML-DSA arrive later as a configuration change. Today every SDK signs DPoP proofs with ES256 and nothing else (§2). |
| D2 | Where a protocol fixes the algorithm (SHA-256 in PKCE S256, in the DPoP `ath` claim and in the RFC 7638 `jkt` thumbprint; HMAC-SHA1 in most TOTP deployments; ES256 for the APNs provider token), we follow the protocol and record it as an interoperability constraint, not a defect. | Changing these unilaterally breaks interop with Keycloak, authenticator apps or Apple. |
| D3 | DPoP keys gain ES384 (P-384) wherever the platform can hold one: the web SDK (WebCrypto), Android (Keystore in the TEE; StrongBox is P-256 only) and iOS (a CryptoKit software key in the Keychain; the Secure Enclave is P-256 only). ES256 stays available and stays the default for hardware-backed keys (§5 Q1). | CNSA 1.0 names P-384. The iOS trade-off (§4.1) means the choice belongs to the deployer, not to us. |
| D4 | The SDK option is an ordered preference list (`dpopAlgorithms`, default `["ES256"]`), intersected with the server's advertised list and with what the chosen key storage supports; the first match wins. With no match the SDK fails with `dpop_key_error` rather than silently falling back. | One rule for five SDKs; a deployer who asked for P-384 learns at once that the server or the storage cannot do it. |
| D5 | An algorithm change takes effect at the next interactive sign-in. A DPoP-bound refresh token stays bound to its key's thumbprint, so the SDK keeps using the existing key until that session ends; it never forces a sign-out to migrate. Push devices whose device key is the DPoP key move with ba-itsys' `PUT /push-mfa/device/rotate-key`. | Forced re-authentication across a user base for a classical-to-classical change is not worth the support load. |
| D6 | The realm's WebAuthn Passwordless policy stays the single source of `pub_key_cred_params`. We publish a recommended order (ES384, ES256, Ed25519, RS256), stop passing `RS1` (RSASSA-PKCS1-v1_5 with SHA-1) even when a realm lists it, and align the web SDK's fallback list with the recommendation. | The list and its order are ours to influence; what an authenticator actually produces is not (§4.2). |
| D7 | The `auth_session` codec keeps its construction (JWE `dir` + AES-GCM, Keycloak's own) and is held to AES-256: the extension warns when a realm's `aes-generated` key is shorter than 256 bits, and the customer guidance (§6) says how to move to one without dropping sessions. | The codec already picks `A256GCM` for a 32-byte key; Keycloak 26.4–26.6 generate 16-byte keys by default and existing realms keep them after an upgrade (§2). |
| D8 | Short-lived secrets we hash ourselves (email and SMS one-time codes) move from SHA-256 to SHA-512 with a stored algorithm marker and a constant-time comparison. | Cheap, and keeps "SHA-384 or SHA-512" true for everything we own, even where entropy rather than the hash is what matters. |
| D9 | Server-side defaults for tokens are documented, not changed: ES384 (ECDSA P-384) or PS384 with a 3072-bit or larger RSA key for realm token signing. The demo realm moves to ES384 so the transcripts and ITs exercise a non-RS256 realm. | Token signing belongs to the deployment and must match what its resource servers accept; our job is to work with any choice and show one that meets CNSA 1.0. |
| D10 | ML-DSA comes in behind the same negotiation once three things exist: registered JOSE/COSE identifiers (the IETF ML-DSA drafts), a Keycloak signature provider that can verify it, and platform support on each SDK's side. Until then nothing ships. | Shipping a private algorithm name would break the "follow the server" rule in D1 and would not interoperate. |
| D11 | TLS stays out of the SDKs: they use the platform TLS stack and pin nothing by default, so a deployment's TLS changes (hybrid key exchange, new certificate chains) need no SDK release. | The advisory's steps 2–4 are the deployment's and platform's job (§6). |

## 2. Inventory

Read from the code at `origin/main` on 4 December 2026 (version 0.6.0 in development). "Step 1" is the advisory's inventory flag: *flagged* means the algorithm is one the advisory names as outside CNSA 2.0 and CNSA 1.0. Owners: **us** (this repository or a Phase Two extension), **Keycloak** (stock Keycloak 26.4–26.8 behavior), **platform** (Apple, Google, browser vendors), **deployment** (realm configuration and infrastructure).

| Component | Algorithm today | Where | Owner | CNSA 2.0 | CNSA 1.0 | Step 1 |
| --- | --- | --- | --- | --- | --- | --- |
| DPoP proof key, iOS | ES256 (P-256), Secure Enclave on devices, CryptoKit software key on simulators; hard-coded `"ES256"` | `ios/.../KeycloakNativeCore/DPoP/DPoPKey.swift` | us; platform (Secure Enclave is P-256 only) | no | no | flagged |
| DPoP proof key, Android | ES256 (`secp256r1`, `SHA256withECDSA`), StrongBox when present, else TEE; JVM software key in `core`; hard-coded `"ES256"` | `android/android/.../KeystoreDPoPKeys.kt`, `android/core/.../dpop/DPoPKey.kt` | us; platform (StrongBox is P-256 only) | no | no | flagged |
| DPoP proof key, web | ES256, WebCrypto `ECDSA` `P-256`, non-extractable, kept in IndexedDB; hard-coded `alg: 'ES256'` | `web/packages/keycloak-web/src/dpop.ts` | us | no | no | flagged |
| DPoP, React Native and Flutter | Delegate to the native SDKs (mode only: `automatic`, `hardware`, `software`, `disabled`) | `react-native/.../NativeKeycloakNative.ts`, `flutter/.../pigeons/messages.dart` | us | as native | as native | as native |
| Advertised DPoP algorithms | The SDKs parse `dpop_signing_alg_values_supported` but never use it to choose a key | `Metadata.swift`, `Metadata.kt`, `metadata.ts` | us | — | — | — |
| DPoP verification, challenge endpoint and token endpoint | Keycloak's `DPoPUtil.Validator`; accepts every asymmetric signature provider: ES256/384/512, RS256/384/512, PS256/384/512, EdDSA (demo metadata transcript). No ML-DSA provider in 26.8 | `keycloak-native-auth/native-auth-endpoint/.../DPoPProofChecker.java`; `demo/transcripts/DPoPBindingIT.metadataAdvertisesTheVerifiedProofAlgorithms.json` | Keycloak | no | ES384, ES512, PS/RS384 accepted | EdDSA, ES256 accepted |
| DPoP `ath`, `jkt` (`cnf.jkt`) | SHA-256, fixed by RFC 9449 and RFC 7638 | SDK `DPoPProof.*`; Keycloak | protocol | no | no | — |
| Protocol text | spec/03 §8 says "Algorithms: `ES256` (preferred), `RS256`"; §7 table says the device key is ES256 | `spec/03-protocol-spec.md` | us | — | — | — |
| Push MFA device JWTs | Signed by the DPoP key (ES256) with `device_token: native`; ba-itsys accepts `RS*` and `ES*` (ES256/384/512), not PS or EdDSA | `keycloak-push-mfa-extension` 2.3.7 `PushMfaKeyUtil` | us (SDK key); ba-itsys (verifier) | no | ES384 accepted | flagged (as sent) |
| Push MFA server tokens (enrollment, confirm) | The realm's default signature algorithm, RS256 when unset | ba-itsys `PushEnrollmentTokenBuilder`, `PushConfirmTokenBuilder` | Keycloak realm / deployment | no | only with RSA ≥3072 or ES384 | — |
| APNs provider token | ES256 from the `.p8` key | `native-auth-push-apns/.../ApnsProviderToken.java` | platform (Apple mandates ES256) | no | no | flagged |
| FCM sender auth | RS256 service-account JWT | ba-itsys `FcmPushNotificationSender` | platform (Google) | no | no | — |
| Passkey registration: requested algorithms | `pub_key_cred_params` from the realm's WebAuthn Passwordless policy in policy order; Keycloak default `ES256,RS256`; demo realm `ES256, RS256`; `RS1` is mapped if a realm lists it | `native-auth-required-actions/.../PasskeyRegistrationOptions.java`; `demo/realm-export/demo-realm.json` | deployment (list); us (pass-through, `RS1`) | no | no | ES256 flagged |
| Passkey registration: SDKs | iOS: the platform API takes no algorithm list (iCloud Keychain passkeys are ES256); Android: list passed through to Credential Manager; web: passed to `navigator.credentials.create`, fallback `[-7, -257]` when the server sends none | `PasskeyPlatform.swift`, `WebAuthnJson.kt`, `passkeys.ts` | platform; us (web fallback) | no | no | ES256 flagged |
| Passkey assertions | Verified by Keycloak (webauthn4j) with the credential's stored COSE algorithm | Keycloak | Keycloak | — | — | — |
| TOTP / HOTP | HMAC-SHA1, 6 digits, 30 s (demo realm `otpPolicyAlgorithm: HmacSHA1`, Keycloak's default) | `demo-realm.json`; `native-totp` reads the realm policy | deployment; authenticator apps | no (SHA-1) | no (SHA-1) | — |
| Email and SMS one-time codes | Random digits from Keycloak's `SecretGenerator`; stored as SHA-256(salt ":" code) in an auth note; compared with `String.equals` | `native-auth-otp-sender/.../OtpCodes.java` | us | no (SHA-256) | no (SHA-256) | — |
| Recovery codes | Keycloak's recovery-codes credential, SHA-512 hashes | `NativeRecoveryCodeAuthenticator.java` (uses Keycloak's provider) | Keycloak | hash yes | hash yes | — |
| PIN | Keycloak's `argon2` password-hash provider (Argon2id, 32-byte hash), spec/20 | `native-auth-pin`, `keycloak-pin` | us / Keycloak | outside the CNSA tables (password hashing) | same | — |
| `auth_session` | Compact JWE, `alg=dir`, `enc` = A128GCM / A192GCM / A256GCM by the size of the realm's `aes-generated` key, `kid` for rotation. Keycloak's default AES key is 16 bytes in 26.4–26.6 and 32 bytes from 26.7 (Keycloak #50250); a realm created earlier keeps its 16-byte key after an upgrade | `native-auth-core/.../session/AuthSessionCodec.java`, `native-auth-endpoint/.../RealmAuthSessionKeys.java` | us (construction); deployment (key size) | only with a 256-bit key | only with a 256-bit key | — |
| SSO cookie code (web, spec/22 §6) | Single-use random code from `SecretGenerator`, PKCE S256 (SHA-256) with a constant-time comparison; the request carries the JWE `auth_session` | `native-auth-endpoint/.../SsoCookieEndpoint.java`, `web/.../ssoCookie.ts` | protocol (RFC 7636 defines only S256 and plain) | no (SHA-256) | no | — |
| PKCE on the challenge endpoint | S256 (spec/03 §2.1) | SDKs | protocol | no (SHA-256) | no | — |
| Magic link | keycloak-magic-link continuation action token: a Keycloak action token, signed with the realm's HMAC key at HS512 (Keycloak's internal signature algorithm), default key 128 bytes | `native-auth-magic-link/.../NativeMagicLinkAuthenticator.java` → keycloak-magic-link | Keycloak | hash yes (SHA-512); HMAC itself is not in the tables | same | — |
| Realm token signing | RS256 with a 2048-bit `rsa-generated` key (Keycloak's default); the demo realm defines no key providers, so it gets that default | `demo-realm.json` | deployment | no | no (2048 bits, SHA-256) | — |
| Token validation in the SDKs | ID token and access token claims are decoded, signatures are not verified: tokens come straight from the token endpoint over TLS (OIDC Core §3.1.3.7). No algorithm is pinned | `web/.../tokens.ts`, `ios/.../Tokens/Tokens.swift`, `android/core/.../tokens/Tokens.kt` | us | agile | agile | — |
| Credential storage | iOS Keychain (`...ThisDeviceOnly`, platform encryption); Android: files sealed with an AES-256-GCM Keystore key; web: IndexedDB, the DPoP private key non-extractable, the refresh token DPoP-bound | `SecureStore.swift`, `KeystoreSecureStore.kt`, `storage.ts` | platform; us | AES-256 where we choose | same | — |
| Test keys and transcripts | ES256 P-256 everywhere: the test software authenticator (`SoftwareAuthenticator`), `DPoPProofs`, the recorded transcripts; a fixed in-memory AES key in `AuthSessionCodecTest` | `keycloak-native-auth/demo/src/test/...`, `demo/transcripts/` | us | — | — | — |
| TLS | The platform stack (URLSession, `HttpURLConnection`, browser `fetch`); no pinning by default (Android lets the app replace the transport) | — | platform; deployment | deployment's | deployment's | deployment's |
| Log references | First 8 hex characters of SHA-256 of a token, for correlation only | `AuthSessionCodec.hashPrefix` | us | not a security function | — | — |
| ALTCHA proof of work (keycloak-bot-protection) | Moving to SHA-512 challenges signed with an HMAC-SHA-512 realm key, in progress in that repository | keycloak-bot-protection | us | yes once merged | yes | — |

What stands out:

- **Every SDK hard-codes ES256 for DPoP and ignores the server's list.** The server side already accepts ES384 and ES512 on every supported Keycloak version, so the gap is entirely in the SDKs.
- **The `auth_session` codec is AES-128 on many realms.** The code is agile; the key is not, because Keycloak 26.4–26.6 generate 128-bit AES keys and an upgrade does not regenerate them.
- **The protocol text pins ES256/RS256** (spec/03 §8). It must say "any algorithm in `dpop_signing_alg_values_supported`" before the SDKs change.
- **Passkeys are ES256 in practice** on every platform authenticator, whatever we request.
- **Nothing in the SDKs blocks a token-signing change.** They never verify token signatures, so a realm can move to ES384 or, later, ML-DSA without an SDK release.

## 3. Principles

1. **Negotiate, don't hard-code.** Where the protocol carries an algorithm list (`dpop_signing_alg_values_supported`, `pub_key_cred_params`, JWKS `alg`), the client picks from it. Hard-coded algorithms are allowed only where the protocol fixes them (D2).
2. **The server's advertised list is the ceiling; the deployer's preference is the order.** The SDK never uses an algorithm the server did not advertise, and never chooses one the deployer did not allow.
3. **Defaults are configurable and conservative.** A default changes in a minor release with a release note, never in a patch; an existing session is never invalidated to apply a new default (D5).
4. **Stock Keycloak 26.4 to 26.8 keeps working.** Every change here must run against the version matrix of spec/16 without Keycloak patches. Anything that needs a newer Keycloak is gated on the server's advertised capability, not on a version number.
5. **Hardware binding and curve size are separate properties.** We do not trade one for the other on the deployer's behalf (§4.1).
6. **Agility includes rotation.** A key or credential enrolled today on a classical algorithm must be replaceable later without losing the account: multiple passkeys per user, DPoP key rotation, push device key rotation, realm key rotation with passive keys.

## 4. Phased plan

### 4.1 Now and near term

**Protocol text.** Amend spec/03 §8 to "Algorithms: any listed in `dpop_signing_alg_values_supported`; clients SHOULD support ES256 and MAY prefer ES384", and the §7 device-key row to match. This is a clarification within the v1.0-rc freeze rules (spec/03 §10.1): the wire format does not change.

**DPoP, all SDKs.**

- Add `dpopAlgorithms` (D4): an ordered list from `ES256`, `ES384` (and later `ES512` and ML-DSA names). The SDK takes the first entry that (a) the server advertises, when it advertises anything, and (b) the configured key storage can create. An empty server list (the server does not verify proofs) means the deployer's first choice is used.
- Persist the algorithm with the key (`Persisted.kind` gains `alg`), so a restored key never signs under the wrong `alg`.
- Apply a changed preference at the next interactive sign-in (D5). The existing iOS rotation hooks (`prepareRotation` / `commitRotation`) carry push device keys across through `PUT /push-mfa/device/rotate-key`; ba-itsys accepts ES384 device keys.
- Transcripts and ITs gain ES384 variants of the DPoP binding cases.

**DPoP per platform.**

- **Web.** WebCrypto supports non-extractable ECDSA P-384 in every browser we target, and the key is a software key either way, so ES384 costs nothing in key protection. Add it now; whether it becomes the web default is §5 Q2.
- **Android.** The Keystore can generate `secp384r1` keys in the TEE on the API levels we support. StrongBox requires only P-256, so an ES384 preference means a TEE key even on a device with StrongBox. Expose that: with `dpopAlgorithms = ["ES384", "ES256"]` and StrongBox available, the SDK uses the TEE for ES384; a deployer who prefers StrongBox puts ES256 first.
- **iOS.** The Secure Enclave generates and signs with P-256 only. ES384 on iOS therefore means a CryptoKit `P384` software key stored in the Keychain (`ThisDeviceOnly`). The trade-off, to be stated in the SDK docs: the Secure Enclave key cannot be extracted even from a compromised device, while the software P-384 key exists in process memory when it signs and in the Keychain at rest, so malware with code execution in the app, or a forensic image of an unlocked device, could copy it and use the refresh token elsewhere. P-384 is stronger classically than P-256, and both fall equally to a quantum computer. For most deployments the hardware-bound P-256 key is the better security property today; CNSA 1.0 compliance is the reason to choose P-384. So on iOS, ES384 is selectable only with `dpop: .software` (or a new explicit mode), never chosen silently by `.automatic`.
- **React Native and Flutter.** Pass `dpopAlgorithms` through to the native SDKs; no crypto of their own.

**Server: narrowing the DPoP list.** Keycloak advertises every asymmetric signature provider, including ES256 and EdDSA, and cannot narrow the list per realm. A deployment that must refuse P-256 proofs needs our challenge endpoint to narrow it: a realm attribute `native-auth.dpop-algorithms` that filters both the metadata and the challenge endpoint's acceptance. Because the challenge endpoint binds the `auth_session`, the code and the post-login session to the proof key (spec/13 D3), narrowing there constrains the whole native flow, though not Keycloak's token endpoint for other clients. Whether to build it is §5 Q3.

**Passkeys.**

- Recommended realm policy order: `ES384, ES256, Ed25519, RS256`. A WebAuthn authenticator uses the first entry it supports, so ES384 comes first for security keys that can do it, ES256 next because every platform passkey provider needs it, Ed25519 for security keys that prefer it, RS256 last for older Windows Hello credentials (which are RSA-2048 and below CNSA 1.0's 3072). Removing ES256 would make passkey registration fail on iOS, Android and most browsers today.
- `PasskeyRegistrationOptions` skips `RS1` with a warning even when a realm lists it (D6).
- The web SDK's fallback list (used only when the server sends no list) becomes `[-35, -7, -8, -257]` (ES384, ES256, EdDSA, RS256).
- A realm that must be CNSA 1.0-strict can list only `ES384`; we document that this excludes iCloud Keychain, Google Password Manager and Windows Hello passkeys and leaves security keys only.

**Server-side token signing (documented, D9).** In order of preference for CNSA 1.0: an `ecdsa-generated` provider with curve P-384 and the realm's default signature algorithm set to ES384; or an `rsa-generated` provider with a 3072- or 4096-bit key and PS384 (or RS384). RS256 with a 3072-bit key meets the modulus requirement but not the SHA-384 one; it is the minimum step for deployments whose resource servers cannot verify anything else. The demo realm moves to ES384 so every IT runs against a non-default realm.

**`auth_session` codec.** No construction change: it already uses A256GCM with a 32-byte key. Add a warning, logged once per realm, when the active `aes-generated` key is shorter than 32 bytes; document the rotation in §6. Keycloak uses the same key for its `KC_RESTART` cookie, which also benefits.

**One-time codes.** `OtpCodes` moves to SHA-512 with an `alg` field in the stored state (absent means SHA-256, so a code sent before an upgrade still verifies within its TTL) and compares with `MessageDigest.isEqual` (D8).

**PKCE.** S256 is the only secure method RFC 7636 defines and OAuth 2.1 requires it; there is no SHA-384 method to move to. The same holds for the DPoP `ath` and `jkt` hashes. SHA-256 in these uses (preimage resistance of a random verifier, a hash of a token, a key thumbprint) is not considered at risk from a quantum computer; we record it as fixed by the protocol (D2).

**Magic link and ALTCHA.** Nothing to change in this repository: action tokens are HS512 under the realm's HMAC key, and keycloak-bot-protection is moving ALTCHA to SHA-512 and HMAC-SHA-512.

### 4.2 Next: ML-DSA and hybrids

- **What has to exist first.** JOSE and COSE identifiers for ML-DSA from the IETF drafts (the algorithm names `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and the `AKP` key type). Keycloak 26.6 and later already parse `AKP` JWKs with those names (`AKPUtils`, `JWKParser`), but none of 26.4–26.8 has an ML-DSA signature provider, so it can neither sign tokens nor verify proofs with it. The JDK has ML-DSA since JDK 24, so the server side is a Keycloak provider away.
- **How the SDKs detect it.** No new mechanism: an ML-DSA name appears in `dpop_signing_alg_values_supported` and in the realm's JWKS. An SDK that supports it and has it in `dpopAlgorithms` uses it. A deployer opts in by adding `ML-DSA-87` (CNSA 2.0) or `ML-DSA-65` to the list. Old SDKs keep using ES256/ES384 because they never listed it.
- **Platforms.** Apple's CryptoKit has ML-DSA in its 2025 releases (iOS 26), and Apple documents Secure Enclave-backed ML-DSA keys; we verify both on devices before relying on them. Android has no ML-DSA in the Keystore that we know of; a software implementation would repeat the iOS trade-off of §4.1. WebCrypto has no ML-DSA in any shipping browser; the WICG "modern algorithms" proposal would add it. The web SDK therefore follows last unless a WebAssembly implementation is acceptable, and the non-extractable property would be lost with one (§5 Q6).
- **Proof and token size.** An ML-DSA-87 signature is 4,627 bytes and its public key 2,592 bytes; a DPoP proof carries both, base64url-encoded, on every request, so the `DPoP` header alone approaches 10 KB. Many proxies and servers cap a header or the header block around 8 KB. The SDKs must measure the proof and the deployment guidance must name the header limits to raise.
- **Hybrid (composite) signatures.** The composite ML-DSA drafts (LAMPS for X.509, matching JOSE work) pair ML-DSA with ECDSA so a proof stays valid if either algorithm survives. When a composite JOSE identifier is registered and Keycloak verifies it, it enters through the same list; we would prefer composite over pure ML-DSA for DPoP during the transition. We do not invent our own dual-signature format (two `DPoP` headers or nested JWS): it would interoperate with nothing.
- **Token signing.** When Keycloak ships an ML-DSA key provider, a realm can sign tokens with it and the SDKs need no change (they do not verify signatures). Resource servers are the gating factor; the guidance will say so.
- **Passkeys.** Post-quantum WebAuthn needs authenticator and platform support (COSE ML-DSA identifiers, then passkey providers). When it exists, the realm policy lists it first and users enroll an additional passkey; we already support several passkeys per user, so no migration flow is needed beyond prompting.

### 4.3 Constraints we cannot fix ourselves

- **Platform authenticators produce ES256.** iCloud Keychain, Google Password Manager and most browser passkey providers create P-256 credentials regardless of the requested list. Apple's platform API does not let an app request algorithms at all.
- **The Secure Enclave and StrongBox are P-256 only** for ECDSA. Hardware-bound P-384 is not available on either platform's strongest key store.
- **TOTP is HMAC-SHA1 in practice.** RFC 6238 allows HMAC-SHA-256 and HMAC-SHA-512, but many authenticator apps ignore the `algorithm` parameter of the provisioning URI and generate SHA-1 codes, which then fail. HMAC-SHA1 is not known to be weak as a MAC, and its security against a quantum adversary is bounded by the key, not by SHA-1's collision weakness; it is still outside CNSA. A realm can choose SHA-256 or SHA-512 if it controls which authenticator apps its users install.
- **Browsers' WebCrypto has no ML-DSA** and no way to keep a WebAssembly key non-extractable.
- **APNs requires ES256; FCM authenticates with RS256.** Both are server-to-vendor credentials outside our protocol.
- **Keycloak's DPoP list is global.** Stock Keycloak accepts every asymmetric algorithm it has a provider for; narrowing needs our extension (§4.1) or disabling providers server-wide.

## 5. Settled questions

Decided on 4 December 2026, each as recommended in the draft.

| # | Question | Decision |
| --- | --- | --- |
| Q1 | Should the default DPoP algorithm on iOS and Android stay ES256 (hardware-bound P-256) or become ES384? | Keep ES256 with hardware keys as the default; ES384 is an explicit opt-in. Hardware binding protects against token theft today; P-384 matters for compliance, not for the quantum threat. Revisit when ML-DSA is available in the Secure Enclave. |
| Q2 | Should the web SDK default to ES384? | Yes, in the next minor release, with a release note. The web key is a software key either way, every supported Keycloak version verifies ES384, and the only risk is a resource server whose DPoP validator lacks it, which `dpopAlgorithms: ['ES256']` restores. |
| Q3 | Build the realm attribute `native-auth.dpop-algorithms` to narrow the accepted DPoP algorithms? | Yes, small and server-side only. Default unset (Keycloak's full list), so nothing changes for existing realms. |
| Q4 | Should the extension refuse, rather than warn about, a realm whose AES key is shorter than 256 bits? | Warn only. Refusing would take sign-in down on upgrade for realms created before Keycloak 26.7. Document the rotation and add a check to the deployment checklist. |
| Q5 | When the server's list and the deployer's preference do not intersect, fail or fall back to ES256? | Fail with `dpop_key_error` and a message naming both lists (D4). A silent fallback defeats the point of configuring it. |
| Q6 | Accept a WebAssembly ML-DSA implementation in the web SDK before browsers ship it? | No. It would trade the non-extractable key for an extractable one; wait for WebCrypto. |
| Q7 | Should the demo realm be CNSA 1.0-strict (ES384 only for passkeys, HMAC-SHA-512 TOTP)? | No: ES384 tokens and a 256-bit AES key, but keep ES256 passkeys and SHA-1 TOTP so the demo works with real phones and authenticator apps. Add a separate "strict" realm to the ITs instead. |
| Q8 | Do we publish a CNSA mapping (this inventory) in the public docs for deployers? | Yes, as a page derived from §2 and §6, kept in step with this spec. Procurement questionnaires now ask for it. |

## 6. Guidance for deployments

What a deployment of the native-auth extensions and SDKs should do now:

1. **TLS.** Terminate with TLS 1.3 at the ingress, load balancer or CDN in front of Keycloak, and enable post-quantum hybrid key exchange where the terminator supports it (the RFC 10024 hybrid groups; browsers and Apple platforms already offer X25519MLKEM768, and the CNSA-aligned group pairs P-384 with ML-KEM-1024). Remove weaker curves and TLS 1.2 suites that are not needed. Use certificates on P-384 or RSA 3072 and above where the certificate authority offers them. The SDKs need no change for any of this: they use the platform TLS stack and do not pin certificates.
2. **Realm keys.** Add an `ecdsa-generated` provider on P-384 and set the realm's default signature algorithm to ES384, or use `rsa-generated` at 3072 or 4096 bits with PS384. Keep the old key enabled but passive until tokens signed with it have expired. Check first that every resource server and client library that verifies the realm's tokens accepts the new algorithm.
3. **AES key.** If the realm's `aes-generated` key is 16 bytes (realms created on Keycloak 26.6 or earlier), add a second `aes-generated` provider with `secretSize` 32 and a higher priority, keep the old one enabled for one `auth_session` lifetime, then disable it. In-flight sign-ins keep working because the JWE header carries the `kid`.
4. **HMAC key.** Keep Keycloak's default `hmac-generated` HS512 key (128 bytes); it signs action tokens, including magic links.
5. **Passkeys.** Set the WebAuthn Passwordless policy's signature algorithms to `ES384, ES256, Ed25519, RS256`. List only `ES384` only if users will register security keys and no platform passkeys.
6. **DPoP.** Require DPoP for native clients. To prefer P-384, set `dpopAlgorithms` to `["ES384", "ES256"]` in the web SDK; on Android this also moves keys from StrongBox to the TEE; on iOS it requires software keys (§4.1). Check that your resource servers' DPoP validators accept ES384.
7. **TOTP.** Leave HMAC-SHA1 unless you control which authenticator apps users install; prefer passkeys over TOTP as the second factor.
8. **Push MFA.** Nothing to configure for algorithms; device keys follow the DPoP choice.

## 7. References

- NSA, *Immediate Actions to Push Toward Post-Quantum*, Cybersecurity Advisory PP-26-4956, December 2026.
- CNSS Policy 15 (CNSA 1.0 and CNSA 2.0 algorithm tables, as reproduced in the advisory's appendix).
- RFC 10024, post-quantum/traditional hybrid key agreement for TLS 1.3 (as cited by the advisory).
- RFC 9449 (DPoP), RFC 7636 (PKCE), RFC 7638 (JWK thumbprint), RFC 6238 (TOTP), OpenID Connect Core 1.0 §3.1.3.7.
- IETF drafts for ML-DSA in JOSE and COSE, and for composite ML-DSA signatures.
- Filippo Valsorda, commentary on the advisory: <https://words.filippo.io/nsa-advisory/> (commentary, not a source of requirements).
- In this folder: spec/03 §8 (DPoP profile), spec/13 D3 (DPoP binding), spec/14 D9–D10 (push device key, APNs), spec/16 (Keycloak versions), spec/20 (PIN), spec/22 §6 (SSO cookie).

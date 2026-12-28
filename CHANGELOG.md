# @germ-network/oauth4swift

## 0.10.1

### Patch Changes

- [#91](https://github.com/germ-network/oauth4swift/pull/91) [`ad4e301`](https://github.com/germ-network/oauth4swift/commit/ad4e3017b91957c337d0cb192189cb479b0c6f62) Thanks [@germ-mark-llm](https://github.com/germ-mark-llm)! - Fix `authResponse(for:)` returning a failed response after a token refresh. When a 401 led to a refresh and the retried request failed too, that response was returned as if it had succeeded; it is now thrown as `OAuth.Errors.httpResponse`, as a failure on the first request already was. This includes a second 401.

## 0.10.0

### Minor Changes

- [#87](https://github.com/germ-network/oauth4swift/pull/87) [`69cc3f6`](https://github.com/germ-network/oauth4swift/commit/69cc3f6dd67691d0c5f9c12356d729c26c9e3b0e) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Rework metadata discovery to follow the specs literally and mirror oauth4webapi.

  **Breaking:** discovery moves from `HTTPFetcher` methods to static functions
  on `OAuth`:

  ```swift
  // before
  let auth = try await fetcher.authServerDiscovery(endpoint: issuer).unwrapped
  let resource = try await fetcher.resourceDiscoveryRequest(url: url).unwrapped

  // after
  let auth = try await OAuth.discoverAuthorizationServer(issuer: issuer, fetcher: fetcher)
  let resource = try await OAuth.discoverProtectedResource(resource: url, fetcher: fetcher)
  ```

  Both helpers return non-optional metadata. Any response status other than 200
  (including a 404, or another 2xx such as 204) now throws instead of returning
  `nil`, as RFC 8414 §3.2 and RFC 9728 §3.2 require 200 for success. Underneath, they combine
  request/process pairs that mirror oauth4webapi's names, which are public for
  callers that want the raw response: `OAuth.discoveryRequest` /
  `OAuth.processDiscoveryResponse` and `OAuth.resourceDiscoveryRequest` /
  `OAuth.processResourceDiscoveryResponse`.

  The public `URL.insertingWellKnownSegment(_:)`,
  `URL.canonicalDiscoveryIdentifier()`, `URL.WellKnownDiscovery` and the
  `OAuth.wellKnownProtectedResource` / `OAuth.wellKnownAuthorizationServer`
  constants are removed.

  Behaviour changes:

  - New `algorithm: OAuth.DiscoveryAlgorithm` on `discoveryRequest`: `.oauth2`
    (RFC 8414, `/.well-known/oauth-authorization-server` inserted before the path)
    or `.oidc` (OpenID Connect Discovery, `/.well-known/openid-configuration`
    appended after the path, e.g. for Keycloak realms). It defaults to `.oauth2`,
    unlike oauth4webapi's `.oidc`, because atproto requires RFC 8414.
  - The returned `issuer`/`resource` must now be identical to the expected
    identifier (RFC 8414 §3.3, RFC 9728 §3.3, OIDC Discovery §4.3). Host case,
    default ports and percent-encoding are no longer normalized away, and
    request URLs are built from the identifier exactly as given. This is
    deliberately stricter than oauth4webapi, which compares `new URL(x).href`
    (normalized). Callers should normalize scheme and host case and the default
    port first; `URL.origin` does that, but only suits path-less identifiers
    such as atproto's, since it drops the path.
  - An `HTTPS` scheme in any letter case is now accepted (RFC 3986 §3.1) and kept
    as given. Against a server that returns the lowercase form, it fails as
    `discoveredIssuerMismatch`/`discoveredResourceMismatch`, not `insecureScheme`.
  - A relative identifier (a `URL` with a base) is resolved against its base
    instead of throwing `missingScheme`; this also resolves network-path
    references (`//host/x`), as the identity comparison's `absoluteString`
    already does.
  - Discovery requests send `Accept: application/json`.
  - The retry at the appended `<path>/.well-known/<suffix>` location is
    removed: no spec defines it.
  - Protected resource identifiers keep a terminating path slash and may carry
    a query, as RFC 9728 §1.2 allows. Issuers still strip a terminating slash
    and reject a query.
  - `.`/`..`/empty path segments are no longer rejected.

### Patch Changes

- [#87](https://github.com/germ-network/oauth4swift/pull/87) [`1769978`](https://github.com/germ-network/oauth4swift/commit/17699783f488435b84ecfaedcb136403108da635) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Build the DPoP proof's `htu` claim from GermConvenience's `URL.origin` plus the
  percent-encoded path (RFC 9449 §4.2). Previously a percent-encoded path was
  decoded (`/a%2Fb` became `/a/b`), so `htu` didn't match the URL actually
  requested, and the scheme kept its original case. The local `URL.origin`
  helper is removed in favour of GermConvenience's.

  The DPoP nonce cache is keyed by the same `URL.origin`, which now normalizes
  scheme and host case, default ports and IP/IDN host forms, so one server's
  nonce is shared across those spellings.

## 0.9.2

### Patch Changes

- [#85](https://github.com/germ-network/oauth4swift/pull/85) [`51a9c3c`](https://github.com/germ-network/oauth4swift/commit/51a9c3ccbeece481a99947f6d6997b9ad4a4cc36) Thanks [@anna-germ](https://github.com/anna-germ)! - Encode DPoP JWT header and claims as unpadded base64url (RFC 7515), so strict authorization servers such as blacksky.app no longer reject the proof with "Invalid padding".

## 0.9.1

### Patch Changes

- [#81](https://github.com/germ-network/oauth4swift/pull/81) [`89cdc86`](https://github.com/germ-network/oauth4swift/commit/89cdc8664ab4e178aa5517af9ee411c483c22096) Thanks [@germ-mark](https://github.com/germ-mark)! - Adopt the renamed GermConvenience and swift-bases APIs in OAuth4Swift.

## 0.9.0

### Minor Changes

- [#72](https://github.com/germ-network/oauth4swift/pull/72) [`4379337`](https://github.com/germ-network/oauth4swift/commit/437933736b9394dd0692463532f8a48fcef6b01d) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Raise the minimum Swift toolchain to 6.3.

  `swift-tools-version` was 6.2 while CI only ever tested `swift:latest`, so the declared
  floor was never actually exercised. Linux CI now tests the floor, the current release,
  and `latest` as an early warning for the next one.

### Patch Changes

- [#75](https://github.com/germ-network/oauth4swift/pull/75) [`044cdfe`](https://github.com/germ-network/oauth4swift/commit/044cdfe6f1ffcfb721899e6308338350e4aea53d) Thanks [@dependabot](https://github.com/apps/dependabot)! - Bump swift-http-types, swift-bases, and swift-log to their latest minor releases.

- [#77](https://github.com/germ-network/oauth4swift/pull/77) [`77ebfba`](https://github.com/germ-network/oauth4swift/commit/77ebfba4c5d6b7b835a96c6643d3c88cd38fa5cc) Thanks [@germ-mark](https://github.com/germ-mark)! - Drop unused `FoundationNetworking` imports so non-Apple platforms do not link it, and require GermConvenience 0.13.0, whose HTTP product no longer imports it. `URLSession` conforms to `HTTPFetcher` from the `GermConvenienceURLSession` product since that release, so callers passing a `URLSession` add that product.

## 0.8.0

### Minor Changes

- [#67](https://github.com/germ-network/oauth4swift/pull/67) [`ca21968`](https://github.com/germ-network/oauth4swift/commit/ca21968df6cf702ed96956c3789c0245a481b62b) Thanks [@germ-mark](https://github.com/germ-mark)! - Expose `OAuth.SessionState.Archive`'s `clientId`, `dPopKey`, and `issuingServer`, and `OAuth.DPoP.Key`'s `alg` and `keyData`, as public; add public inits to `AccessToken`, `RefreshToken`, and `TokenState` and expose `TokenState.grantExpiry` / `.scopes`.

  A consumer re-homing a session archive (and its secrets) into zeroizing custody needs to read and rebuild these without the type's synthesized `Codable` shape — a bridge through a coder keyed on property names breaks silently, at runtime, on any field rename or hand-written `CodingKeys`. Widening visibility and construction removes that fragility. Behavior is unchanged.

  Also widens the `swift-crypto` dependency to `from: "5.0.0"` (org-wide move to swift-crypto 5; no code changes needed, full suite passes).

- [#67](https://github.com/germ-network/oauth4swift/pull/67) [`70d7cc9`](https://github.com/germ-network/oauth4swift/commit/70d7cc9657e0d508701178bef50122bc38b9f7cf) Thanks [@germ-mark](https://github.com/germ-mark)! - Hold the session's secrets in zeroizing custody via `swift-secret-bytes`.

  `OAuth.DPoP.Key.keyData` is now a `SecretBytes` (was `Data`), and
  `OAuth.AccessToken.value` / `OAuth.RefreshToken.value` are `SecretBytes` (were
  `String`). The persisted `OAuth.SessionState.Archive` therefore carries
  `@SecretField` secrets and is `Codable` **only** into a `SecretArchive`; any
  other coder (e.g. `JSONEncoder`) throws rather than writing a private scalar or
  token plainly. `AccessToken`/`RefreshToken`/`DPoP.Key` drop `Hashable` — a
  secret's hash is a leak vector, and `SecretField` is deliberately not `Hashable`
  — keeping `Equatable`.

  - **The text bridge lives in `swift-secret-bytes` now** — `SecretBytes(utf8:)`
    and `SecretBytes.utf8String()`, added in 0.6.0 (germ-network/swift-secret-bytes#16),
    rather than a local helper. A `String` is materialized only where one is
    actually needed — the `Authorization` header and the RFC 7009 revocation form
    body — as a transient copy. This package revision-pins that addition until
    0.6.0 cuts.
  - **`OAuth.TokenGrammar`** validates a token on ingest against RFC 6749's own
    grammar — Appendix A.12/A.17 `access-token`/`refresh-token = 1*VSCHAR`, with
    `VSCHAR = %x20-7E` (Appendix A) — and throws `OAuth.Errors.malformedToken` on
    a value outside it. RFC 6750 §2.1's narrower `b64token` is deliberately **not**
    enforced at ingest: it constrains a Bearer _credential_, not the token, and
    §§1.4/1.5 make the value opaque to the client. `OAuth.TokenGrammar.isBearerSafe(_:)`
    exposes it for callers that need it.
  - **`OAuth.Token.asCredential(_:)`** forms a full `Authorization` credential —
    scheme, one space, token — for `OAuth.CredentialScheme.bearer` (RFC 6750 §2.1
    `credentials = "Bearer" 1*SP b64token`) and `.dpop` (RFC 9449 §7.1
    `credentials = "DPoP" 1*SP token68`); those two productions are the same set,
    so one predicate and one former serve both. `asBearerToken` / `asDPoPToken`
    delegate to it, and the wire path forms its headers through them, so no call
    site prepends a scheme itself. The former requires the grammar
    (`TokenGrammar.isToken68(_:)`, the scheme-neutral spelling of `isBearerSafe`),
    throwing `OAuth.Errors.tokenNotBearerSafe` otherwise.
  - **`OAuth.Token.asBearerToken`** returns the full RFC 6750 §2.1 **credential**
    — `credentials = "Bearer" 1*SP b64token`, scheme + one space + token (a space,
    _not_ the colon that separates the header name), on the shared `Token`
    protocol so access and refresh tokens both get it. It **requires** the
    `b64token` grammar, throwing the new `OAuth.Errors.tokenNotBearerSafe`
    otherwise: the token stays opaque and ingest keeps enforcing only `1*VSCHAR`,
    but at the point a Bearer _credential_ is formed the narrower grammar is the
    one that governs. The wire path forms its Bearer header through this accessor,
    so the scheme lives in exactly one place. `materializedValue` stays the
    prefix-less, unvalidated exit for the other transports.
  - The `Authorization` header path materializes the token once, outside the
    DPoP/Bearer branch, instead of in each arm.
  - **Legacy plaintext archives still decode.** `OAuth.SessionState.LegacyArchive`
    is the pre-zeroizing JSON shape (token `String`s, base64 `Data` DPoP scalar),
    and `OAuth.SessionState.Archive.decodeLegacy(_:)` migrates one into the
    zeroizing form — so an app whose own archive nests the session archive can
    keep reading what it already persisted.

  **Breaking:** the `String`-based token initializers are now `throws` (an empty
  token cannot be a `SecretBytes`), the token/key types drop `Hashable`, and the
  platform floor rises to iOS 18 (swift-secret-bytes 0.5.0's own floor). The
  `OAuth.SessionState.*.mock()` helpers are now `throws` accordingly.
  `OAuth.DPoP.Key.generateP256()` stays non-`throws`: the wrap can only fail on an
  empty scalar, which a generated P-256 key never is.

## 0.7.0

### Minor Changes

- [#63](https://github.com/germ-network/oauth4swift/pull/63) [`61c613e`](https://github.com/germ-network/oauth4swift/commit/61c613ed9609badb0da202c0248a1605082f0668) Thanks [@germ-mark](https://github.com/germ-mark)! - Follow-ups to the `.well-known` discovery URL fix:

  - `resourceDiscoveryRequest`/`authServerDiscovery` now validate that the
    discovered `resource`/`issuer` claim matches the requested identifier
    (RFC 9728 §3.3 / RFC 8414 §3.3), throwing `discoveredResourceMismatch` /
    `discoveredIssuerMismatch` otherwise. The comparison canonicalizes both
    sides (lowercased scheme/host, default port removed, path percent-encoding
    and Unicode normalization made consistent) so equivalent identifiers that
    differ only superficially — host case, an explicit default port, hex-case
    in a percent-escape, or Unicode normalization form — aren't rejected as a
    mismatch.
  - `insertingWellKnownSegment` now rejects (rather than silently normalizes)
    identifiers carrying userinfo, a query, a fragment, or a
    `.`/`..`/empty path segment — including a percent-encoded one (`%2e`) —
    throwing `invalidResourceIdentifier`. A missing scheme now throws
    `missingScheme` and a missing host throws `missingHost`, distinctly.
  - A 404 at the RFC-compliant location now retries once at the pre-fix
    "append" location before reporting no metadata, for authorization/resource
    servers that only serve the legacy path. Both URLs are now derived from a
    single parse of the source identifier.
  - The helper and its `.well-known` suffix constants are now public, and moved
    to `URL+WellKnownDiscovery.swift` alongside the package's other `URL`
    extensions.

  Known behavior changes from the pre-[#61](https://github.com/germ-network/oauth4swift/issues/61) baseline, kept as-is: a query string
  on the identifier is now rejected rather than silently forwarded; an
  identifier with more than one trailing slash is now rejected rather than
  normalized; discovery may issue a second HTTP request (the legacy-location
  retry) where it previously issued exactly one.

### Patch Changes

- [#59](https://github.com/germ-network/oauth4swift/pull/59) [`385d372`](https://github.com/germ-network/oauth4swift/commit/385d37229c0378f810e611cb7c0634f222ce7b39) Thanks [@germ-mark](https://github.com/germ-mark)! - Add Android CI. No source change — the package was already fully portable (it already
  carries two `canImport(FoundationNetworking)` gates), so this just wires up the leg.

  Verified with a clean Android cross-build including the test target
  (`swift build --build-tests --swift-sdk aarch64-unknown-linux-android28`) — builds and
  links green from an empty `.build`.

- [#61](https://github.com/germ-network/oauth4swift/pull/61) [`ee01408`](https://github.com/germ-network/oauth4swift/commit/ee014081d228e61a41c3d37c3641a238adb89aaa) Thanks [@nnabeyang](https://github.com/nnabeyang)! - Fix `.well-known` discovery URL construction for Protected Resource Metadata
  (RFC 9728 §3.1) and Authorization Server Metadata (RFC 8414 §3.1). Both
  `resourceDiscoveryRequest(url:)` and `authServerDiscovery(endpoint:)` now insert
  `.well-known/oauth-protected-resource` / `.well-known/oauth-authorization-server`
  **between the host and any existing path**, preserving the original path's
  percent-encoding, port, and query, instead of appending it. Discovery against
  resource identifiers or issuer URLs that carry a path (e.g.
  `https://api.example.com/xrpc`) now hits the RFC-compliant metadata endpoint
  and no longer silently 404s.

- [#64](https://github.com/germ-network/oauth4swift/pull/64) [`4d5f120`](https://github.com/germ-network/oauth4swift/commit/4d5f120a94bf467c0a11bd19c20019009de6a67c) Thanks [@nnabeyang](https://github.com/nnabeyang)! - Preserve the existing refresh token when a refresh response omits `refresh_token`.

  RFC 6749 §6 lets an authorization server renew the access token without rotating
  the refresh token, in which case the client keeps using the one it already holds.
  The refresh path rebuilt the token state from the response alone, so an omitted
  `refresh_token` cleared the stored one. The session was then left with nothing to
  send on the next refresh and effectively signed the user out once the access token
  expired.

  The refresh path now carries the existing refresh token over. `fetchedOn` is
  restamped so the `refresh(debounce:)` gate still sees that a refresh just happened,
  and a `refresh_token_timeout` that arrives without a `refresh_token` now restates
  the preserved token's expiry, per
  [draft-ietf-oauth-refresh-token-expiration](https://www.ietf.org/archive/id/draft-ietf-oauth-refresh-token-expiration-01.html):
  "The authorization server MAY return these values even if the response contains no
  refresh_token field in the response, in which case the values correspond to the
  presented refresh_token." A response that does include a `refresh_token` continues
  to replace the stored one.

- [#66](https://github.com/germ-network/oauth4swift/pull/66) [`97664ff`](https://github.com/germ-network/oauth4swift/commit/97664ff418602928db3846bbf482dcfa599dcde8) Thanks [@germ-mark](https://github.com/germ-mark)! - Treat a present-but-empty `refresh_token` in a token response as absent. Some
  servers send `"refresh_token": ""` rather than omitting the field; the value
  passed the nil-only guard and overwrote the stored token with an empty value,
  undoing the preservation added for omitted refresh tokens. An empty value now
  falls through to the existing token, which is kept in force.

- [#65](https://github.com/germ-network/oauth4swift/pull/65) [`ecca2d4`](https://github.com/germ-network/oauth4swift/commit/ecca2d44a91aebc6a070de039d0f77f009098fee) Thanks [@germ-mark](https://github.com/germ-mark)! - Fix build against GermConvenience 0.8.0, which split `HTTPDataResponse`,
  `HTTPFetcher`, `BundledHTTPRequest`, `HTTPStreamFetcher`, and `URLScheme` out of
  the base `GermConvenience` library into a new `GermConvenienceHTTP` product.
  Adds the `GermConvenienceHTTP` product dependency and the matching import
  everywhere those types are used, and raises the floor to `from: "0.8.0"` since
  that's the first version carrying the split product this package now needs.

  No public API change — this only restores buildability against current
  GermConvenience releases.

## 0.6.0

### Minor Changes

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`4458abe`](https://github.com/germ-network/oauth4swift/commit/4458abe55e058f84475d7eee92fdd03b2f97de0d) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Add `ClientAuth.Method` and `ClientAuth.SecretMethod` protocols; conform `None`, `SecretBasic`, and `SecretPost`

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`fc3addb`](https://github.com/germ-network/oauth4swift/commit/fc3addb88e553e30eeb8bc8cbad09206ce429411) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Add `revocationRequest` to `ClientAuth.Authenticable`; add `RevocableToken` enum with `token_type_hint` support (RFC 7009)

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`98faa4c`](https://github.com/germ-network/oauth4swift/commit/98faa4c6b95eeae649965f34273e886d882f5fd4) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Require GermConvenience 0.3.0, and adopt its response helpers

  The dependency floor moves to 0.3.0, which makes `BundledHTTPRequest.request`
  `private(set)` and `body` `let`. The three sites that assigned header fields in
  place now use `settingHeader(_:for:)`. Anything depending on oauth4swift resolves
  0.3.0 too.

  Drops the local `HTTPDataResponse.successOrThrow` copy in favour of the version
  lifted into GermConvenience as `expectSuccess(orError:)`, and collapses the
  hand-rolled `.result`/`.error` switches in the PAR and token-endpoint paths onto
  `get(mapError:)`.

  0.3.0 also fixes `HTTPDataResponse.success`, which both of those paths use: a 2xx
  whose body fails to decode now reports the real `DecodingError` rather than being
  retried as an error body — previously a malformed token response surfaced as
  `Errors.invalidRequest`. A non-2xx whose body is not an OAuth error response (a
  proxy's HTML, an empty body) now throws `HTTPResponseError.unsuccessful` with the
  status and bytes intact rather than a bare `DecodingError`.

### Patch Changes

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`4f12212`](https://github.com/germ-network/oauth4swift/commit/4f1221206cb9570130a84c2f56ed8309f7058129) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Make all AuthServerMetadata properties public

- [#53](https://github.com/germ-network/oauth4swift/pull/53) [`c0deef1`](https://github.com/germ-network/oauth4swift/commit/c0deef18ac2d2fdb46963083eb5b93ef4029e13a) Thanks [@nnabeyang](https://github.com/nnabeyang)! - Preserve refresh tokens when token refresh fails with transient OAuth server errors.

- [#56](https://github.com/germ-network/oauth4swift/pull/56) [`fc515f0`](https://github.com/germ-network/oauth4swift/commit/fc515f0b8ba5e2ef3b46c9f2db703c85ec488994) Thanks [@germ-mark](https://github.com/germ-mark)! - fix the client_secret_basic Authorization header: add the "Basic " scheme prefix and form-url-encode the client id and secret

- [#52](https://github.com/germ-network/oauth4swift/pull/52) [`0f47abc`](https://github.com/germ-network/oauth4swift/commit/0f47abc013d1796757a5be79ee1a01b70d915788) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Skip refresh token requests when the server does not advertise `refresh_token` in `grant_types_supported`

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`b165de4`](https://github.com/germ-network/oauth4swift/commit/b165de4fee2d5ab120cd67a0ed47e9b648530647) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Fix missing client_id when not using PAR for authorization

- [#57](https://github.com/germ-network/oauth4swift/pull/57) [`c0c2c42`](https://github.com/germ-network/oauth4swift/commit/c0c2c420513126e0e089a8688bc310e2a30950a4) Thanks [@germ-mark](https://github.com/germ-mark)! - Preserve the session on any refresh failure other than a 400 `invalid_grant`, including error bodies that aren't structured OAuth errors. A `TokenRefreshOptions.validate` that throws now propagates rather than terminating the session, per its documented contract that throwing means validity couldn't be resolved; a thrown `tokenInvalid` still terminates, since validators shared with the authorize flow signal invalidity that way.

- [#58](https://github.com/germ-network/oauth4swift/pull/58) [`8b826f4`](https://github.com/germ-network/oauth4swift/commit/8b826f45f9a509530a84fb486daa934796065813) Thanks [@germ-mark](https://github.com/germ-mark)! - Add `OAuth.Errors.refreshNotSupported`

  Thrown by the refresh gate when the server's `grant_types_supported` excludes
  `refresh_token`, so the session is preserved (skip) rather than terminated, and
  callers can distinguish "this server can never refresh - plan around
  access-token expiry" from a transient failure. Note: adding a case to a public
  enum breaks exhaustive switches over `OAuth.Errors`; no known consumer has one.

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`1da4bb8`](https://github.com/germ-network/oauth4swift/commit/1da4bb891ae97967da6a7bf8fc3b333b81e647ab) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Add resolveMaybe to AuthServerMetadata to fetch optional URLs in AS metadata

- [#48](https://github.com/germ-network/oauth4swift/pull/48) [`88c1a79`](https://github.com/germ-network/oauth4swift/commit/88c1a796c8ebcee26f1ad57bf5047818448cb9f1) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Add notSupported error to OAuth.Errors

## 0.5.0

### Minor Changes

- [#43](https://github.com/germ-network/oauth4swift/pull/43) [`6646f16`](https://github.com/germ-network/oauth4swift/commit/6646f1638454241c95e8c41af6f7784f1c2996fb) Thanks [@germ-mark](https://github.com/germ-mark)! - \* pass the tokenRequest as a sendable protocol rather than a closure
  - separate out TokenRequestOptions into TokenRefreshOptions and TokenAuthorizeOptions
    - Implement those as protocols, so that TokenAuthorizeOptions can return an associated type
  - remove additional parameters from the Session state storage, defer to the client to process what it needs out of the additional parameters, return it in the validation output, and store it alongside this session archive

## 0.4.0

### Minor Changes

- [#45](https://github.com/germ-network/oauth4swift/pull/45) [`9810721`](https://github.com/germ-network/oauth4swift/commit/981072154d7ccf5310cd3d153ad8be2c127baa32) Thanks [@germ-mark](https://github.com/germ-mark)! - \* adjust sessioncapabilities to push state management to the implementer
  - adjust the refresh api to debounce for recently refreshed token

### Patch Changes

- [#42](https://github.com/germ-network/oauth4swift/pull/42) [`318c672`](https://github.com/germ-network/oauth4swift/commit/318c6729cfe4bd32689010e2cc6dbe2213c773cf) Thanks [@germ-mark](https://github.com/germ-mark)! - \* add a optional created date on Token, make the codesharing protocol internal
  - adjust the mocks to be more configurable
  - use TimeInterval consistently instead of Int

## 0.3.5

### Patch Changes

- [#40](https://github.com/germ-network/oauth4swift/pull/40) [`354d3e2`](https://github.com/germ-network/oauth4swift/commit/354d3e2c480b18c1a61881029a340f02f939a424) Thanks [@germ-mark](https://github.com/germ-mark)! - correctly use base64url encoding in dpop

## 0.3.4

### Patch Changes

- [#38](https://github.com/germ-network/oauth4swift/pull/38) [`dbffccf`](https://github.com/germ-network/oauth4swift/commit/dbffccfa1fb1d0f02f6b0781bb9fb32ad3e76674) Thanks [@germ-mark](https://github.com/germ-mark)! - adopt 0.2.1 germconvenience without base64urlencoded and with revised bundled http request

## 0.3.3

### Patch Changes

- [#34](https://github.com/germ-network/oauth4swift/pull/34) [`cbe874a`](https://github.com/germ-network/oauth4swift/commit/cbe874a199f3a988e82316b06fcfcfefe52ac8d2) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Move LazyResource to GermConvenience

## 0.3.2

### Patch Changes

- [#35](https://github.com/germ-network/oauth4swift/pull/35) [`6b47973`](https://github.com/germ-network/oauth4swift/commit/6b479730f871d02b98e04317cb6dd964d7e35e8e) Thanks [@germ-mark](https://github.com/germ-mark)! - expose api to refresh only, catch a bad response and reset the session by saving nil, and add a session archive merge operation

- [#35](https://github.com/germ-network/oauth4swift/pull/35) [`6b47973`](https://github.com/germ-network/oauth4swift/commit/6b479730f871d02b98e04317cb6dd964d7e35e8e) Thanks [@germ-mark](https://github.com/germ-mark)! - Patch authenticatedRequest to retry on a nonce failure

## 0.3.1

### Patch Changes

- [#31](https://github.com/germ-network/oauth4swift/pull/31) [`fe25ea0`](https://github.com/germ-network/oauth4swift/commit/fe25ea03e3fcecfc03491be97aa05a35c25ebaed) Thanks [@germ-mark](https://github.com/germ-mark)! - fix inverted nonce check branch on auth or resource server

## 0.3.0

### Minor Changes

- [#27](https://github.com/germ-network/oauth4swift/pull/27) [`3e6a1e8`](https://github.com/germ-network/oauth4swift/commit/3e6a1e8b5e294683c4b4492b3224ea72e7cff3de) Thanks [@germ-mark](https://github.com/germ-mark)! - Discovery endpoints should return an optional

- [#30](https://github.com/germ-network/oauth4swift/pull/30) [`546a5ef`](https://github.com/germ-network/oauth4swift/commit/546a5ef4aa1cfa1af6e9a11e549e5f31aaef4728) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm), [@germ-mark](https://github.com/germ-mark)! -

  ## The package product is now named `OAuth4Swift`

  This frees up `OAuth` to be a type namespace (we don't want a Type and Module with the same name, see: https://forums.swift.org/t/fixing-modules-that-contain-a-type-with-the-same-name/3025)

  ## Collecting types under `OAuth` namespace

  This isn't a comprehensive renaming, but types that were worked on in this PR mostly got collected under `OAuth`

  - This formalizes a number of types previously prefixed OAuth
  - Mainly, OAuth provides a home for free functions previously under `OAuthComponents`, that comprise a main contribution of this repository
  - Allows for a little bit of concision when operating within `OAuth` when we can drop the prefix. (i.e. we should make a namespace anytime we're tempted to start a prefix pattern)

  ## Client Auth

  Oh yea, we wanted to implement client authentication. The client auth types give us a correct home for "free" functions that were previously hung on auth configs. `ClientAuth` provides us a useful namespace for separating ClientAuth from other portions

  Client Auth is separated into two protocols for the Client Auth components and composition

  ### `ClientAuth.Component`
  - Implementations of objects that perform the authetication conform to this protocol. They're expected to be held within a client/session, so don't themselves hold on to e.g. clientId and instead take it as a parameter when authenticating.
  - Some auth components may contain mutable state. These can be implemented as classes, contained in a parent actor protecting all session state, and the access pattern supports this

  ### `ClientAuth.Authenticable`
  - Every client must use authentication, so `SessionCapabilities` now conforms to `ClientAuthenticable`
  - The other type of object conforming to `ClientAuthenticable` is the initial authorize flow, which needs to perform negotiation between the auth methods the client and server support. `Authorizer.negotiate` performs this, returning a stub ClientAuthenticable from which the initial state can be saved and re-restored into a Session object.

  ## Archive/Restore

  We now have 2 portions of mutable state in the session archive: tokenState, and clientAuth. The session archive immutably saves the auth type, and exposes methods to merge in updated clientAuth and tokenState archives.

### Patch Changes

- [#18](https://github.com/germ-network/oauth4swift/pull/18) [`97134e2`](https://github.com/germ-network/oauth4swift/commit/97134e2d82b8d5fb545197d64a84ba33b022214c) Thanks [@anna-germ](https://github.com/anna-germ)! - Make AuthServerMetadata's dpopSigningAlgValuesSupported list public

- [#23](https://github.com/germ-network/oauth4swift/pull/23) [`d750a1b`](https://github.com/germ-network/oauth4swift/commit/d750a1b62c6748eab8dc829d00bf19be3613dbc8) Thanks [@germ-mark](https://github.com/germ-mark)! - fix: apply refreshed session state after token rotation

- [#19](https://github.com/germ-network/oauth4swift/pull/19) [`31d45aa`](https://github.com/germ-network/oauth4swift/commit/31d45aacc9dd1dfa345838ed9fc393b1eb5ecfe6) Thanks [@germ-mark](https://github.com/germ-mark)! - Remove duplicate lazy Issuer requirement, which can be fulfilled by lazyAuthServerMetadata

## 0.2.0

### Minor Changes

- [#13](https://github.com/germ-network/oauth4swift/pull/13) [`fab1414`](https://github.com/germ-network/oauth4swift/commit/fab141411927b00ed356ca9102e207c9593a5613) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Change signature for tokenValidator

  `tokenValidator` previously returned a `SessionState.Mutable` which leaked internal implementation details into the consuming code. Instead, `tokenValidator` now just asynchronously returns a `Bool` and the `SessionState.Mutable` is constructed in the `processAuthorizationCodeOAuth2Response` method and the private `refresh` method in `OAuthSessionCapabilities`.

  The `tokenValidator` also now receives an "immutable" copy of the previous `SessionState`, allowing clients to validate that for instance the `additionalParams` on a token haven't changed during refresh. When `tokenValidator` is called from `processAuthorizationCodeOAuth2Response`, the previous `SessionState` is nil, since we don't have a previous session.

- [#16](https://github.com/germ-network/oauth4swift/pull/16) [`daf14a5`](https://github.com/germ-network/oauth4swift/commit/daf14a56914b5b98e8c67b3406545af77e0241f7) Thanks [@germ-mark](https://github.com/germ-mark)! - adopt swift-http-types via GermConvenience

  add typed HTTPField.Name(s) for DPoP and DPoP-Nonce

### Patch Changes

- [#13](https://github.com/germ-network/oauth4swift/pull/13) [`c8cd10f`](https://github.com/germ-network/oauth4swift/commit/c8cd10ffe48c1cbe7a16d9cc07e8b5fb8766a8b2) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Store OAuth Client in SessionState

- [#15](https://github.com/germ-network/oauth4swift/pull/15) [`3e82534`](https://github.com/germ-network/oauth4swift/commit/3e82534d87a072fd5ecf4dcd3f5b5ec919581a49) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Fix handling of missing scope in token response

- [#13](https://github.com/germ-network/oauth4swift/pull/13) [`e7ba1d0`](https://github.com/germ-network/oauth4swift/commit/e7ba1d09872a724ac8dd700f29757fc7a517d845) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Add support for draft-ietf-oauth-refresh-token-expiration

  The new [draft-ietf-oauth-refresh-token-expiration](https://drafts.oauth.net/rt-expiration/draft-ietf-oauth-refresh-token-expiration.html) from the OAuth WG at IETF allows for Authorization Servers to signal to clients when:

  - the Authorization Grant expires
  - the Refresh Token expires

  This allows a client to know that the refresh token isn't even valid anymore, before attempting to do a token refresh.

## 0.1.0

### Minor Changes

- [#11](https://github.com/germ-network/oauth4swift/pull/11) [`0de45c7`](https://github.com/germ-network/oauth4swift/commit/0de45c752a7a043ac1589831f56b88625fe28b86) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Rename parameters for consistency

  The following parameters were renamed:

  - `redirectURL` to `redirectURI`
  - `callbackURL` is now `redirectURI` in `OAuthClient` (the replacement for `AppCredentials`)
  - `func finishAuthorization` and `func validateAuthResponse` now take a `callbackURL` parameter instead of `redirectURI`
  - `func validateAuthResponse` now can also take just the parameters from the `callbackURL` via `callbackParameters` instead, this is an array of `URLQueryItem`
  - `func validateAuthResponse` now returns a branded type `AuthResponseParameters` instead of a `ParsedRedirect`. This is the `callbackParameters` passed to `authorizationCodeGrantRequest`, which has a subscript to get the values for an individual query parameter, e.g, `callbackParameters["code"].first`
  - `func authorizationCodeGrantRequest` now accepts a `redirectURI: URL` and `callbackParameters: AuthResponseParameters` parameters instead of `redirectUrl` and `parsedRedirect`
  - `func validateAuthResponse` now takes a `callbackURL` parameter instead of `redirectURL` and `expectedState` is now an optional string, allowing for usage against OAuth 2.0 servers, where the `state` parameter is not required. (`AuthorizeInputs` still generates a `state` parameter value by default, and this isn't optional)

- [#11](https://github.com/germ-network/oauth4swift/pull/11) [`0de45c7`](https://github.com/germ-network/oauth4swift/commit/0de45c752a7a043ac1589831f56b88625fe28b86) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Rename AppCredentials to OAuthClient

  - `AppCredentials` struct is renamed to `OAuthClient`
  - `appCredentials` as a parameter has been renamed to `clientMetadata`

### Patch Changes

- [#11](https://github.com/germ-network/oauth4swift/pull/11) [`0de45c7`](https://github.com/germ-network/oauth4swift/commit/0de45c752a7a043ac1589831f56b88625fe28b86) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Support AuthorizeInput scopes being different from OAuthClient scopes

- [#11](https://github.com/germ-network/oauth4swift/pull/11) [`0de45c7`](https://github.com/germ-network/oauth4swift/commit/0de45c752a7a043ac1589831f56b88625fe28b86) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Improve error handling in `validateAuthResponse`

  When we receive an `error` parameter back from the `userAuthenticator` (e.g., the user denies the authorization request), `validateAuthResponse` will now throw more specific errors than just `OAuthError.redirectError`. The following more specific errors are supported:

  - `OAuthError.accessDenied` for when the user denies the authorization grant
  - `OAuthError.invalidRequest` if the authorization request was malformed
  - `OAuthError.invalidScope` if the scope requested was invalid

  Whilst there are [more expected OAuth Errors](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1), the other errors are throw as `OAuthError.redirectError(error, errorDescription?)`. The `error` parameter to the `OAuthError.redirectError` is always forced to lowercase, per specification.

  We don't currently support `error_uri`, only `error` and `error_description`.

- [#11](https://github.com/germ-network/oauth4swift/pull/11) [`0de45c7`](https://github.com/germ-network/oauth4swift/commit/0de45c752a7a043ac1589831f56b88625fe28b86) Thanks [@ThisIsMissEm](https://github.com/ThisIsMissEm)! - Fix missing Authorization header for DPoP Requests

## Earlier than 0.1.0

We had two earlier tags for `0.0.1` and `0.0.2` prior to having release tooling in place.

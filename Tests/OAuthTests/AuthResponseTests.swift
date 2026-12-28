import Foundation
import GermConvenience
import GermConvenienceHTTP
import GermConvenienceMocks
import HTTPTypes
import Testing

@testable import OAuth4Swift

@Suite("Authenticated resource responses")
struct AuthResponseTests {
	static let resourceUrl = URL(string: "https://resource.example.com/record")!

	@Test(
		"a failed retry after a refresh throws its response",
		arguments: [
			HTTPResponse.Status.found, .badRequest, .forbidden, .internalServerError,
		])
	func failedRetryThrows(status: HTTPResponse.Status) async throws {
		let mock = await Self.refreshingFetcher(
			retry: .status(status, data: "retry".utf8Data))

		try await expectThrownResponse(from: mock, status: status, body: "retry")
		#expect(await mock.requests(for: Self.resourceUrl).count == 2)
	}

	@Test("a second 401 after a refresh throws, without refreshing again")
	func secondUnauthorizedThrows() async throws {
		let mock = await Self.refreshingFetcher(
			retry: .status(.unauthorized, data: "retry".utf8Data))

		try await expectThrownResponse(from: mock, status: .unauthorized, body: "retry")
		#expect(await mock.requests(for: Self.resourceUrl).count == 2)
		#expect(await mock.requests(for: RefreshGateTests.tokenUrl).count == 1)
	}

	@Test("a successful first response is returned without a refresh")
	func firstSuccessReturns() async throws {
		let mock = await MockHTTPFetcher()
			.on(Self.resourceUrl)
			.enqueue(.success(.ok("first")))

		let result = try await Self.authResponse(from: mock)

		#expect(result.data == "first".utf8Data)
		#expect(await mock.requests(for: Self.resourceUrl).count == 1)
		#expect(await mock.requests(for: RefreshGateTests.tokenUrl).isEmpty)
	}

	@Test("a successful retry, sent with the refreshed token, is returned")
	func successfulRetryReturns() async throws {
		let mock = await Self.refreshingFetcher(
			retry: .status(.created, data: "retry".utf8Data))

		let result = try await Self.authResponse(from: mock)

		#expect(result.response.status == .created)
		#expect(result.data == "retry".utf8Data)
		#expect(await mock.requests(for: RefreshGateTests.tokenUrl).count == 1)
		let retry = try #require(await mock.requests(for: Self.resourceUrl).last)
		#expect(retry.request.headerFields[.authorization] == "Bearer new-at")
	}

	@Test("a first failure other than 401 throws without a refresh")
	func firstFailureThrows() async throws {
		let mock = await MockHTTPFetcher()
			.on(Self.resourceUrl)
			.enqueue(.success(.status(.forbidden, data: "first".utf8Data)))

		try await expectThrownResponse(from: mock, status: .forbidden, body: "first")
		#expect(await mock.requests(for: RefreshGateTests.tokenUrl).isEmpty)
	}

	private static func refreshingFetcher(retry: HTTPDataResponse) async -> MockHTTPFetcher {
		await MockHTTPFetcher()
			.on(resourceUrl)
			.enqueue(.success(.status(.unauthorized, data: "first".utf8Data)))
			.on(RefreshGateTests.tokenUrl)
			.enqueue(.success(.ok(RefreshGateTests.tokenResponseBody)))
			.on(resourceUrl)
			.enqueue(.success(retry))
	}

	private static func authResponse(
		from fetcher: MockHTTPFetcher
	) async throws -> HTTPDataResponse {
		try await GateTestSession(
			metadata: RefreshGateTests.metadata(grantTypes: nil),
			fetcher: fetcher
		)
		.authResponse(for: .init(url: resourceUrl))
	}

	private func expectThrownResponse(
		from fetcher: MockHTTPFetcher,
		status: HTTPResponse.Status,
		body: String
	) async throws {
		do {
			let returned = try await Self.authResponse(from: fetcher)
			Issue.record("returned \(returned.response.status) instead of throwing")
		} catch OAuth.Errors.httpResponse(let response) {
			#expect(response.response.status == status)
			#expect(response.data == body.utf8Data)
		}
	}
}

import XCTest
#if canImport(DeviceCheck)
import DeviceCheck
#endif
@testable import SynheartAuth

/// The `reason` the App Attest bridge reports when it has no attestation. The
/// native runtime reads a NULL result as a broken crypto callback (`CRYPTO`,
/// not retryable), so a failure must come back as an empty blob and a reason.
final class AttestationFailureReasonTests: XCTestCase {
    private func decode(_ json: String) throws -> [String: String] {
        let data = Data(json.utf8)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: String])
    }

    func testFailureJSONHasEmptyBlobAndReason() throws {
        let obj = try decode(attestationFailureJSON(.timeout))
        XCTAssertEqual(obj["format"], "apple-app-attest")
        XCTAssertEqual(obj["blob"], "")
        XCTAssertEqual(obj["reason"], "timeout")
    }

    func testTokensMatchTheRuntime() {
        XCTAssertEqual(AttestationFailureReason.timeout.rawValue, "timeout")
        XCTAssertEqual(AttestationFailureReason.transient.rawValue, "transient")
        XCTAssertEqual(AttestationFailureReason.unsupported.rawValue, "unsupported")
        XCTAssertEqual(AttestationFailureReason.misconfigured.rawValue, "misconfigured")
        XCTAssertEqual(AttestationFailureReason.unknown.rawValue, "unknown")
    }

    #if canImport(DeviceCheck)
    func testAppAttestErrorsMapToReasons() {
        XCTAssertEqual(
            AttestationFailureReason.from(DCError(.unknownSystemFailure)),
            .transient
        )
        XCTAssertEqual(
            AttestationFailureReason.from(DCError(.serverUnavailable)),
            .transient
        )
        XCTAssertEqual(AttestationFailureReason.from(DCError(.invalidKey)), .transient)
        XCTAssertEqual(
            AttestationFailureReason.from(DCError(.featureUnsupported)),
            .unsupported
        )
        XCTAssertEqual(
            AttestationFailureReason.from(DCError(.invalidInput)),
            .misconfigured
        )
    }
    #endif

    func testOtherErrorsAreTransient() {
        struct Stall: Error {}
        XCTAssertEqual(AttestationFailureReason.from(Stall()), .transient)
    }
}

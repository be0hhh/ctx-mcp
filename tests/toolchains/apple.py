"""Swift Package Manager with a real XCTest target."""


def run(matrix):
    manifest = """\
// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "Probe",
    targets: [
        .executableTarget(name: "Probe"),
        .testTarget(name: "ProbeTests")
    ]
)
"""
    source = "Sources/Probe/main.swift"
    test = "Tests/ProbeTests/ValueTests.swift"
    matrix.case("swift", {"Package.swift": manifest, source: "print(17)\n",
                          test: "// Test target placeholder\n"},
                {source: "print(MissingProbe)\n"}, "MissingProbe",
                artifact=".build/debug/Probe", normal=True, tests={test: """\
import Foundation
import XCTest
final class ValueTests: XCTestCase {
    func testValue() throws {
        let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        try "ran".write(to: here.appendingPathComponent("tested.ok"),
                        atomically: true, encoding: .utf8)
        XCTAssertEqual(17, __EXPECTED__, "matrix_mismatch")
    }
}
"""})

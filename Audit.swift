import Foundation

struct AuditExit: Decodable {
    let address: String?
    let location: String?
    let source: String
}

struct AuditIntelligence: Decodable {
    let state: String
    let address: String?
    let score: Int?
    let sampled: Double?
    let cached: Bool?
    let risks: [String: Bool?]?
    let country: String?
    let city: String?
    let region: String?
    let asn: String?
    let organization: String?
    let networkType: String?
    let timezone: String?
}

struct AuditDNS: Decodable {
    let state: String
    let fakeIP: Bool?
    let resolver: String?
    let resolvers: [String]?
    let source: String?
    let organization: String?
}

struct AuditUDP: Decodable {
    let state: String
    let addresses: [String]
    let replies: Int
    let total: Int
}

struct AuditLatency: Decodable, Identifiable {
    let host: String
    let status: Int?
    let durationMs: Int?
    var id: String { host }
}

struct PublicAudit: Decodable {
    let checked: Double
    let claudeAddress: String?
    let domestic: AuditExit
    let cloudflare: AuditExit
    let intelligence: AuditIntelligence
    let dns: AuditDNS
    let udp: AuditUDP
    let latency: [AuditLatency]

    var date: Date { Date(timeIntervalSince1970: checked) }
}

struct CLIAudit: Decodable {
    let path: String?
    let version: String?
    let installations: Int
    let installedVia: String?
    let cachedAccount: Bool
    let running: Int
    let overrides: [String]
    let userDigest: String?
    let machineDigest: String?
    let browserLanguage: String?
}

struct AuditRepair: Decodable {
    let state: String
}

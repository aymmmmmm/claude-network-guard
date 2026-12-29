import Foundation
import SwiftUI

// The helper returns only allowlisted names and semantic states. Do not render
// unchecked labels or values from the on-disk history.
struct PrivacySample: Decodable {
    let schema: Int
    let platform, scope, settings_status, config_root, effective_session: String
    let user_file_flags, caller_flags: [String: String]
    let review, source_differences: [String]

    static let fields = [
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "停用非必要流量", "Disable nonessential traffic"),
        ("DISABLE_TELEMETRY", "停用使用统计", "Disable usage metrics"),
        ("DO_NOT_TRACK", "请求不跟踪", "Do not track"),
        ("DISABLE_ERROR_REPORTING", "停用错误报告", "Disable error reports"),
        ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "停用满意度调查", "Disable surveys"),
        ("DISABLE_FEEDBACK_COMMAND", "停用反馈命令", "Disable feedback command"),
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "启用 OpenTelemetry", "Enable OpenTelemetry"),
        ("CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL", "启用 OTel 调查", "Enable surveys for OTel"),
        ("DISABLE_AUTOUPDATER", "停用自动更新", "Disable auto-updates"),
        ("DISABLE_UPDATES", "停用全部更新", "Disable all updates"),
        ("CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "停用功能开关获取", "Disable feature flag fetch"),
        ("DISABLE_GROWTHBOOK", "停用 GrowthBook", "Disable GrowthBook")
    ]
    static let keys = Set(fields.map { $0.0 })
    static let values = ["on", "off", "on_nonempty", "unknown", "empty"]
    var readable: Bool { ["read", "absent"].contains(settings_status) }
    var observed: Int { Set(user_file_flags.keys).union(caller_flags.keys).count }
    var valid: Bool {
        guard schema == 1, platform == "darwin", scope == "observations_only",
              effective_session == "unknown", ["default", "custom"].contains(config_root),
              ["read","absent","invalid_json","invalid_format","unsafe_file","unsafe_path",
               "changed","too_large","unavailable"].contains(settings_status),
              settings_status == "read" || user_file_flags.isEmpty,
              source_differences.allSatisfy(Self.keys.contains) else { return false }
        return [user_file_flags, caller_flags].allSatisfy { pairs in
            pairs.allSatisfy { Self.keys.contains($0.key) && Self.values.contains($0.value) }
        }
    }
}

struct PrivacyChange: Decodable {
    let time: Int
    let kinds, keys, sources: [String]
    static let captions = [
        "versions": ("版本变化，已复查配置", "Versions changed, settings rechecked"),
        "settings": ("隐私设置变化", "Privacy settings changed"),
        "read_error": ("设置读取失败", "Cannot read settings"),
        "recovered": ("已恢复读取", "Settings readable again"),
        "state_reset": ("记录异常，已重建基准", "Damaged history, baseline rebuilt")
    ]
    func title(_ english: Bool) -> String {
        kinds.compactMap { Self.captions[$0] }.map { english ? $0.1 : $0.0 }.joined(separator: " · ")
    }
    var valid: Bool {
        (0..<4102444800).contains(time) && !kinds.isEmpty && kinds.count <= Self.captions.count
          && kinds.allSatisfy { Self.captions[$0] != nil }
          && keys.count <= 12 && keys.allSatisfy(PrivacySample.keys.contains)
          && sources.count <= 6 && sources.allSatisfy { PrivacyReport.names[$0] != nil }
    }
}

struct PrivacyReport: Decodable {
    let schema, checked: Int
    let sample: PrivacySample
    let versions: [String: String]
    let events: [PrivacyChange]
    let notify: Bool
    static let names = ["desktop":"Desktop", "bundled":"Desktop Code", "npm":"npm",
                        "native":"Native", "homebrew":"Homebrew", "ssh":"SSH"]
    static func decode(_ bytes: Data) -> Self? {
        guard bytes.count <= 131072,
              let s = try? JSONDecoder().decode(Self.self, from: bytes),
              s.schema == 1, (0..<4102444800).contains(s.checked), s.sample.valid,
              s.versions.allSatisfy({ pair in
                  Self.names[pair.key] != nil && (pair.value == "?" ||
                      pair.value.range(of: #"^[0-9]{1,7}\.[0-9]{1,7}\.[0-9]{1,7}$"#,
                                       options: .regularExpression) != nil)
              }),
              s.events.count <= 50, s.events.allSatisfy({ $0.valid }),
              !s.notify || !s.events.isEmpty else { return nil }
        return s
    }

    // Independent of the network worker, with a bounded runtime and a single consumer.
    static func run(_ callback: @escaping (PrivacyReport?) -> Void) {
        guard let script = Bundle.main.url(forResource: "privacy_watch", withExtension: "py")
        else { callback(nil); return }
        DispatchQueue.global(qos: .utility).async {
            let process = Process()
            let output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            process.arguments = ["-I", "-B", script.path, "scan"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            do { try process.run() } catch { DispatchQueue.main.async { callback(nil) }; return }
            let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 15, execute: timeout)
            let bytes = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            timeout.cancel()
            let result = process.terminationStatus == 0 ? Self.decode(bytes) : nil
            DispatchQueue.main.async { callback(result) }
        }
    }
}

struct PrivacyPanel: View {
    let report: PrivacyReport?
    let english, busy, failed, unread: Bool
    let scan, acknowledge: () -> Void
    private func tr(_ zh: String, _ en: String) -> String { english ? en : zh }

    private func meaning(_ value: String?) -> String {
        switch value {
        case "on": return tr("开", "On")
        case "on_nonempty": return tr("开（非空）", "On (nonempty)")
        case "off": return tr("关", "Off")
        case "empty": return tr("空值", "Empty")
        case nil: return tr("未设置", "Unset")
        default: return tr("未判定", "Unknown")
        }
    }

    @ViewBuilder private func rows(_ s: PrivacySample) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
            GridRow {
                Text(tr("开关", "Switch"))
                Text(tr("用户设置", "User file"))
                Text(tr("检查进程", "Checker"))
            }.foregroundStyle(.secondary)
            ForEach(PrivacySample.fields.indices, id: \.self) { i in
                let (key, zh, en) = PrivacySample.fields[i]
                GridRow {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr(zh, en))
                        Text(key).font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary).textSelection(.enabled)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                    Text(s.readable ? meaning(s.user_file_flags[key]) : tr("未判定", "Unknown"))
                    Text(meaning(s.caller_flags[key]))
                }
            }
        }.padding(.vertical, 8)
    }

    @ViewBuilder private func details(_ r: PrivacyReport) -> some View {
        let s = r.sample
        HStack {
            if !s.readable {
                Text(tr("用户设置无法读取，已保留上次基准", "Cannot read settings. Prior baseline retained."))
                    .foregroundStyle(.orange)
            } else {
                Text(tr("\(s.observed)/12 项有显式设置", "\(s.observed)/12 explicitly set")).bold()
            }
            if s.settings_status == "absent" { Text(tr("无用户设置文件", "No user file")) }
            Spacer()
            Text(Date(timeIntervalSince1970: Double(r.checked)), style: .time).monospacedDigit()
            Text(tr("每分钟复查", "Every minute")).foregroundStyle(.secondary)
        }
        if !r.versions.isEmpty {
            Text(r.versions.keys.sorted().map { (PrivacyReport.names[$0] ?? "") + "  " + (r.versions[$0] ?? "?") }
                .joined(separator: "     ·     ")).monospacedDigit()
        } else { Text(tr("未发现已知版本", "No known versions found")) }
        if s.review.contains("review_updates") { Text(tr("更新可能已停用", "Updates may be disabled")).foregroundStyle(.orange) }
        if s.review.contains("review_remote_control") { Text(tr("请核对 Remote Control 的可用性", "Check Remote Control availability")).foregroundStyle(.orange) }
        if s.review.contains("review_separate_otel_policy") { Text(tr("请单独核对 OpenTelemetry 策略", "Check the OpenTelemetry policy")) }
        if !s.source_differences.isEmpty { Text(tr("两个来源有差异，请核对目标会话", "Sources disagree. Check the session.")).foregroundStyle(.orange) }
        if s.review.contains("nonempty_counts_even_if_false") {
            Text(tr("部分禁用项即使写成 0 也会生效。", "Some disable switches also apply when set to 0."))
        }
        DisclosureGroup(tr("查看 12 项设置", "View 12 switches")) {
            rows(s)
        }
        if let latest = r.events.first {
            Divider()
            HStack {
                Label(latest.title(english), systemImage: "bell.badge")
                    .foregroundStyle(unread ? Color.orange : Color.secondary)
                Spacer()
                if unread { Button(tr("标为已读", "Mark read"), action: acknowledge) }
            }
            DisclosureGroup(tr("变化记录（\(r.events.count)）", "Change history (\(r.events.count))")) {
                ForEach(r.events.indices, id: \.self) { i in
                    let event = r.events[i]
                    let date = Date(timeIntervalSince1970: Double(event.time))
                    let names = event.sources.compactMap { PrivacyReport.names[$0] } + event.keys
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(date.formatted(date: .abbreviated, time: .standard)).foregroundStyle(.secondary)
                            Text(event.title(english))
                        }
                        if !names.isEmpty {
                            Text(names.joined(separator: " · ")).font(.system(.caption, design: .monospaced))
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 6)
                }
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(tr("Claude 隐私与版本", "Claude privacy and versions"), systemImage: "hand.raised")
                    .font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                Spacer()
                Button(tr(busy ? "检查中…" : "立即复查", busy ? "Checking…" : "Check now"), action: scan)
                    .disabled(busy)
            }
            if failed {
                Text(tr("隐私检查暂不可用，网络守护独立运行。", "Privacy check unavailable. Network guard runs separately."))
                    .foregroundStyle(.orange)
            } else if let r = report {
                details(r)
            } else { ProgressView().controlSize(.small) }
            Text(tr("只看用户设置和检查进程。未设置不等于已关闭。版本取各来源已安装的最高版本。",
                    "User file and checker only. Unset does not mean off. Highest installed version per source."))
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(Color.white.opacity(0.11)))
    }
}

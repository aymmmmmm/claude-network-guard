import AppKit
import Network
import ServiceManagement
import SwiftUI

enum GuardCode: String, Decodable {
    case ready, paused, tunnel, rules, baseline, probe, address
    case tunnelUnknown = "tunnel_unknown"
    case networkChange = "network_change"

    var title: String {
        switch self {
        case .ready: "达拉斯线路可用"
        case .paused: "Claude Code 已暂停联网"
        case .tunnel: "Shadowrocket 已断开"
        case .tunnelUnknown: "无法确认 Shadowrocket 已连接"
        case .rules: "需要选回达拉斯配置"
        case .baseline: "需要先确认达拉斯线路"
        case .probe: "达拉斯线路未能通过检查"
        case .address: "检测到 Claude 换了线路"
        case .networkChange: "网络已切换，正在检查"
        }
    }

    var guidance: String {
        switch self {
        case .ready: "刚刚确认 Claude 网页和 Claude Code 的服务地址都能经达拉斯访问。"
        case .paused: "点击「恢复联网」后，会先检查达拉斯再恢复。"
        case .tunnel, .tunnelUnknown: "请打开 Shadowrocket 并连接。连接恢复后会自动重试。"
        case .rules: "在 Shadowrocket 选用达拉斯断流熔断配置，把全局路由设为「配置」。"
        case .baseline: "核实 Shadowrocket 已连到达拉斯，再保存该出口。"
        case .probe: "已暂停受保护会话的联网。若反复出现，请在 Shadowrocket 检查达拉斯节点。"
        case .address: "已暂停受保护会话的联网。回到原来的达拉斯出口后会自动恢复。"
        case .networkChange: "确认仍走达拉斯后，会自动恢复受保护会话的联网。"
        }
    }
}

struct BrowserResult: Decodable, Equatable {
    let state: String
    let checked: Double
}

struct Diagnostic: Decodable, Identifiable {
    let id: String
    let state: String
    let detail: String
    let value: String?
}

private struct Status: Decodable, Equatable {
    let allowed: Bool
    let reason: String
    let code: GuardCode
    let port: Int
    let paused: Bool
    let checked: Double
    let pid: Int32
    let webRTC: BrowserResult?
}

final class GuardMenu: NSObject, NSApplicationDelegate, NSMenuDelegate, ObservableObject {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let pathMonitor = NWPathMonitor()
    private let statusURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/Claude Network Guard/status.json")
    private var backend: Process?
    private var timer: Timer?
    private var dashboard: NSWindow?
    @Published private var status: Status?
    @Published private(set) var report: [Diagnostic] = []
    @Published private(set) var reportFailed = false
    @Published private(set) var checking = false
    @Published private(set) var copiedCommand = false
    private var nextRestart = Date.distantPast

    private var script: URL? { Bundle.main.url(forResource: "guard", withExtension: "py") }
    var isHealthy: Bool { status?.allowed == true }
    var isReady: Bool { status != nil }
    var isPaused: Bool { status?.paused == true }
    var code: GuardCode? { status?.code }
    var currentReason: String { status?.reason ?? "尚无有效的出口检查结果。" }
    var lastChecked: Date? { status.map { Date(timeIntervalSince1970: $0.checked) } }
    var browserResult: BrowserResult? { status?.webRTC }

    func applicationDidFinishLaunching(_ notification: Notification) {
        item.menu = menu
        menu.delegate = self
        refresh()
        showDashboard()
        checkNow()
        pathMonitor.pathUpdateHandler = { [weak self] _ in
            DispatchQueue.main.async { self?.networkChanged() }
        }
        pathMonitor.start(queue: DispatchQueue(label: "local.claude-network-guard.path"))
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(networkChanged), name: NSWorkspace.didWakeNotification, object: nil
        )
        timer = Timer.scheduledTimer(withTimeInterval: 0.7, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        showDashboard()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        timer?.invalidate()
        pathMonitor.cancel()
        if let backend, backend.isRunning { backend.terminate() }
    }

    private func refresh() {
        if backend?.isRunning != true && Date() >= nextRestart {
            startBackend()
        }
        if backend?.isRunning == true,
           let bytes = try? Data(contentsOf: statusURL),
           let value = try? JSONDecoder().decode(Status.self, from: bytes),
           value.pid == backend?.processIdentifier,
           Date().timeIntervalSince1970 - value.checked < 10 {
            if status != value { status = value }
        } else if status != nil {
            status = nil
        }
        let isHealthy = status?.allowed == true
        let image = NSImage(systemSymbolName: isHealthy ? "checkmark.shield.fill" : "xmark.shield.fill",
                            accessibilityDescription: isHealthy ? "达拉斯出口正常" : "Claude 守护异常")
        image?.isTemplate = false
        item.button?.image = image?.withSymbolConfiguration(
            .init(paletteColors: [isHealthy ? NSColor.systemGreen : NSColor.systemRed]))
        item.button?.toolTip = status?.code.title ?? "正在核对达拉斯出口"
    }

    private func startBackend() {
        nextRestart = Date().addingTimeInterval(5)
        guard let script else { return }
        let worker = Process()
        worker.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        worker.arguments = ["-B", script.path, "monitor", String(ProcessInfo.processInfo.processIdentifier)]
        worker.standardInput = FileHandle.nullDevice
        worker.standardOutput = FileHandle.nullDevice
        worker.standardError = FileHandle.nullDevice
        do {
            try worker.run()
            backend = worker
        } catch {
            backend = nil
        }
    }

    @objc private func networkChanged() {
        if let backend, backend.isRunning, status != nil {
            kill(backend.processIdentifier, SIGUSR1)
            status = nil
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        refresh()
        menu.removeAllItems()
        let summary = menu.addItem(withTitle: status?.code.title ?? "正在核对达拉斯出口",
                                   action: nil, keyEquivalent: "")
        summary.isEnabled = false
        menu.addItem(.separator())
        add("打开守护面板", #selector(showDashboard))
        add(checking ? "正在重新检测…" : "一键检测环境", #selector(checkNow), enabled: !checking)
        add("在浏览器检测 WebRTC", #selector(openWebRTC), enabled: status != nil)
        add("打开 Shadowrocket", #selector(openShadowrocket))
        add("复制 Claude Code 保护启动命令", #selector(copyLaunch))
        add(status?.paused == true ? "恢复 Claude Code 联网" : "暂停 Claude Code 联网", #selector(togglePause),
            enabled: status != nil)
        menu.addItem(.separator())
        let login = add("登录时启动", #selector(toggleLoginItem))
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        add("退出 Claude 网络守护", #selector(quit))
    }

    @discardableResult private func add(_ title: String, _ action: Selector, enabled: Bool = true) -> NSMenuItem {
        let option = NSMenuItem(title: title, action: action, keyEquivalent: "")
        option.target = self
        option.isEnabled = enabled
        menu.addItem(option)
        return option
    }

    @objc func showDashboard() {
        if dashboard == nil {
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 700, height: 740),
                styleMask: [.titled, .closable, .miniaturizable, .resizable],
                backing: .buffered, defer: false
            )
            window.title = "Claude 网络守护"
            window.isReleasedWhenClosed = false
            window.minSize = NSSize(width: 570, height: 490)
            window.contentView = NSHostingView(rootView: GuardDashboard(controller: self))
            window.center()
            dashboard = window
        }
        NSApp.activate(ignoringOtherApps: true)
        dashboard?.makeKeyAndOrderFront(nil)
    }

    @objc func checkNow() {
        guard let script, !checking else { return }
        showDashboard()
        copiedCommand = false
        checking = true
        reportFailed = false
        if let backend, backend.isRunning, status != nil {
            kill(backend.processIdentifier, SIGHUP)
        }
        let check = Process()
        let results = Pipe()
        check.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        check.arguments = ["-B", script.path, "report"]
        check.standardOutput = results
        check.standardError = results
        do {
            try check.run()
        } catch {
            checking = false
            show("无法运行检测", error.localizedDescription)
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let bytes = results.fileHandleForReading.readDataToEndOfFile()
            DispatchQueue.main.async {
                self?.checking = false
                if let values = try? JSONDecoder().decode([Diagnostic].self, from: bytes) {
                    self?.report = values
                } else {
                    self?.reportFailed = true
                    self?.report = []
                }
            }
        }
    }

    @objc func openWebRTC() {
        guard let status, let url = URL(string: "http://127.0.0.1:\(status.port)/webrtc") else { return }
        NSWorkspace.shared.open(url)
    }

    @objc func openShadowrocket() {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.liguangming.Shadowrocket") {
            NSWorkspace.shared.openApplication(at: url, configuration: .init())
        }
    }

    @objc func copyLaunch() {
        guard let script else { return }
        let path = script.path.replacingOccurrences(of: "'", with: "'\\''")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString("/usr/bin/python3 -B '\(path)' launch", forType: .string)
        copiedCommand = true
        showDashboard()
    }

    @objc func togglePause() {
        if let backend, backend.isRunning { kill(backend.processIdentifier, SIGUSR2) }
    }

    @objc private func toggleLoginItem() {
        do {
            let item = SMAppService.mainApp
            if item.status == .enabled {
                try item.unregister()
            } else {
                try item.register()
                if item.status == .requiresApproval {
                    SMAppService.openSystemSettingsLoginItems()
                }
            }
        } catch {
            show("无法更改登录项", error.localizedDescription)
        }
    }

    private func show(_ title: String, _ message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    @objc private func quit() { NSApp.terminate(nil) }
}

private struct Finding {
    let title: String
    let result: String
    let impact: String
    var attention = false
}

struct GuardDashboard: View {
    @ObservedObject var controller: GuardMenu

    private var color: Color {
        controller.isHealthy ? .green : controller.isReady ? .red : .secondary
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                statusCard
                protection
                diagnostics
                details
            }
            .padding(24)
            .frame(maxWidth: 800)
            .frame(maxWidth: .infinity)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var statusCard: some View {
        HStack(alignment: .top, spacing: 15) {
            Image(systemName: controller.isHealthy ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                .font(.system(size: 27, weight: .semibold))
                .foregroundStyle(color)
                .frame(width: 49, height: 49)
                .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 13))
            VStack(alignment: .leading, spacing: 5) {
                Text(controller.code?.title ?? "正在检查达拉斯线路")
                    .font(.title2.weight(.semibold))
                Text(controller.code?.guidance ?? "确认线路可用后，就能开启受保护的 Claude Code。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let date = controller.lastChecked {
                    Text("上次核对 " + date.formatted(date: .omitted, time: .standard))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(color.opacity(0.25)))
    }

    private var protection: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("保护 Claude Code").font(.headline)
            Text(protectionMessage)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("复制保护启动命令", action: controller.copyLaunch)
                    .buttonStyle(.borderedProminent)
                    .disabled(!controller.isHealthy)
                if controller.isPaused || controller.isHealthy {
                    Button(controller.isPaused ? "恢复联网" : "暂停联网", action: controller.togglePause)
                }
                Spacer(minLength: 8)
                Button("打开 Shadowrocket", action: controller.openShadowrocket)
            }
        }
    }

    private var protectionMessage: String {
        if controller.copiedCommand && controller.isHealthy {
            return "命令已复制。粘贴到本机终端执行。当前会话需要用这条命令重新打开。"
        }
        if controller.isHealthy {
            return "用下方命令启动 Claude Code。达拉斯掉线时，只暂停这类会话联网。"
        }
        return "保护只对用启动命令打开的本机会话生效。"
    }

    private var diagnostics: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("浏览器地址检查").font(.headline)
                Spacer()
                if controller.checking { ProgressView().controlSize(.small) }
                Button("重新检查", action: controller.checkNow)
                    .disabled(controller.checking)
            }
            VStack(alignment: .leading, spacing: 0) {
                findingRow(browserFinding)
                Button("检测浏览器", action: controller.openWebRTC)
                    .disabled(!controller.isReady)
                    .padding(.leading, 12)
                    .padding(.bottom, 12)
            }
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    private func findingRow(_ finding: Finding) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(finding.title).font(.callout.weight(.semibold))
                Spacer(minLength: 8)
                Text(finding.result)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(finding.attention ? Color.orange : Color.secondary)
                    .multilineTextAlignment(.trailing)
            }
            Text(finding.impact).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 8)
        .padding(.horizontal, 12)
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 12) {
            DisclosureGroup("本机检查结果") {
                if controller.reportFailed || controller.report.isEmpty {
                    Text(controller.reportFailed ? "本次没有检测结果，请重新检查。" : "正在检查…")
                        .foregroundStyle(.secondary)
                        .padding(.top, 8)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(controller.report) { value in
                            findingRow(finding(for: value))
                        }
                    }
                    .padding(.top, 6)
                }
            }
            DisclosureGroup("技术信息") {
                VStack(alignment: .leading, spacing: 6) {
                    Text(controller.currentReason)
                    ForEach(controller.report) { value in
                        Text(value.detail)
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 8)
            }
        }
    }

    private func finding(for value: Diagnostic) -> Finding {
        switch (value.id, value.state) {
        case ("proxy", "on"):
            return Finding(title: "应用代理", result: "系统代理已开",
                           impact: "使用系统代理设置的应用会通过 Shadowrocket 上网。")
        case ("proxy", "off"):
            return Finding(title: "应用代理", result: "系统代理未开",
                           impact: "按系统设置上网的应用可能直接联网。需要代理时，在 Shadowrocket 开启系统代理。")
        case ("tunnel", "on"):
            return Finding(title: "终端连接", result: "Shadowrocket 已连接",
                           impact: "终端也可以通过 Shadowrocket 访问 Claude。")
        case ("tunnel", _):
            return Finding(title: "终端连接", result: value.state == "off" ? "代理通道已断开" : "尚未确认",
                           impact: "请在 Shadowrocket 确认连接已开启。", attention: true)
        case ("rules", "matched"):
            return Finding(title: "Claude 固定线路", result: "已设为达拉斯",
                           impact: "达拉斯掉线时，Claude 不会自动切换到别的节点。")
        case ("rules", "different"):
            return Finding(title: "Claude 固定线路", result: "需要选回达拉斯配置",
                           impact: "在 Shadowrocket 选回达拉斯断流熔断配置。", attention: true)
        case ("rules", _):
            return Finding(title: "Claude 固定线路",
                           result: controller.isHealthy ? "已实测达拉斯出口" : "尚未确认达拉斯",
                           impact: "当前线路以 Claude 的实测结果为准。",
                           attention: !controller.isHealthy)
        case ("ipv6", "absent"):
            return Finding(title: "额外公网地址", result: "本机未发现",
                           impact: "本机网卡未发现可直接上网的 IPv6 地址。浏览器地址另行检测。")
        case ("ipv6", "present"):
            return Finding(title: "额外公网地址", result: "发现公网 IPv6 地址",
                           impact: "浏览器可能使用不同地址。请运行浏览器检测。",
                           attention: true)
        case ("ipv6", _):
            return Finding(title: "额外公网地址", result: "本次未查到",
                           impact: "请重新检测。", attention: true)
        case ("dns", "tunnel"):
            return Finding(title: "网址查询", result: "默认经由 Shadowrocket",
                           impact: "浏览器如果有单独的安全 DNS 设置，可在浏览器里核对。")
        case ("dns", _):
            return Finding(title: "网址查询", result: "需要核对",
                           impact: "请检查 Shadowrocket 的 DNS 设置。",
                           attention: true)
        case ("time", _):
            let timezone = value.value.flatMap(TimeZone.init(identifier:))
            let place = timezone?.localizedName(for: .generic, locale: Locale(identifier: "zh-Hans"))
            return Finding(title: "检测记录时间", result: place ?? value.value ?? "未知",
                           impact: value.state == "override" ? "检测进程设了单独的时区，系统时区见上方。" :
                               "检测记录按 Mac 的系统时间显示。")
        case ("environment", "override"):
            return Finding(title: "启动设置", result: "发现自定义连接设置",
                           impact: "可能存在另设的代理或服务地址。展开「技术信息」查看来源。",
                           attention: true)
        case ("environment", _):
            return Finding(title: "启动设置", result: "本次未发现自定义设置",
                           impact: "这次检查的是本程序。终端可能有单独设置。")
        default:
            return Finding(title: "应用代理", result: "系统代理状态未知",
                           impact: "请点「重新检查」。", attention: true)
        }
    }

    private var browserFinding: Finding {
        let title = "浏览器公网地址"
        guard let browser = controller.browserResult else {
            return Finding(title: title, result: "尚未检测",
                           impact: "检测浏览器是否会向网页显示另一个公网地址。")
        }
        let date = Date(timeIntervalSince1970: browser.checked).formatted(date: .omitted, time: .shortened)
        switch browser.state {
        case "aligned":
            return Finding(title: title, result: "上次与达拉斯一致", impact: "\(date) 的测试结果。更换浏览器或网络后可重新检测。")
        case "different":
            return Finding(title: title, result: "上次发现不同地址", impact: "\(date) 的测试结果。请在浏览器检查 WebRTC 设置。",
                           attention: true)
        case "not_seen":
            return Finding(title: title, result: "上次未看到公网地址", impact: "\(date) 的测试结果。测试服务不通也可能出现这一结果。")
        default:
            return Finding(title: title, result: "上次没有测出结果", impact: "\(date) 的测试结果。请在常用浏览器重试。",
                           attention: true)
        }
    }
}

let app = NSApplication.shared
let delegate = GuardMenu()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()

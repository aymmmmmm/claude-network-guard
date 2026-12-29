import AppKit
import Network
import ServiceManagement
import Security
import SwiftUI
import UserNotifications

enum GuardCode: String, Decodable {
    case ready, paused, tunnel, rules, baseline, probe, address
    case tunnelUnknown = "tunnel_unknown"
    case networkChange = "network_change"

    var title: String {
        switch self {
        case .ready: "俄勒冈线路可用"
        case .paused: "Claude Code 已暂停联网"
        case .tunnel: "Shadowrocket 已断开"
        case .tunnelUnknown: "无法确认 Shadowrocket 已连接"
        case .rules: "需要选回俄勒冈配置"
        case .baseline: "需要先确认俄勒冈线路"
        case .probe: "俄勒冈线路未能通过检查"
        case .address: "检测到 Claude 换了线路"
        case .networkChange: "网络已切换，正在检查"
        }
    }

    var guidance: String {
        switch self {
        case .ready: "刚刚确认 Claude 网页和 Claude Code 的服务地址都能经俄勒冈访问。"
        case .paused: "恢复联网前，守护会重新核对固定俄勒冈出口。"
        case .tunnel, .tunnelUnknown: "请打开 Shadowrocket 并连接。连接恢复后会自动重试。"
        case .rules: "在 Shadowrocket 选用俄勒冈断流熔断配置，把全局路由设为「配置」。"
        case .baseline: "核实 Shadowrocket 已连到俄勒冈，再保存该出口。"
        case .probe: "已暂停受保护会话的联网。若反复出现，请在 Shadowrocket 检查俄勒冈节点。"
        case .address: "已暂停受保护会话的联网。回到原来的俄勒冈出口后会自动恢复。"
        case .networkChange: "确认仍走俄勒冈后，会自动恢复受保护会话的联网。"
        }
    }
}

struct BrowserResult: Decodable, Equatable {
    let state: String
    let checked: Double
}

struct EndpointProbe: Decodable, Equatable {
    let host: String
    let code: GuardCode
    let address: String?
    let durationMs: Int
    let reason: String?
}

struct Diagnostic: Decodable, Identifiable {
    let id: String
    let state: String
    let detail: String
    let value: String?
}

struct GuardEvent: Decodable, Identifiable, Equatable {
    let id: String
    let code: GuardCode
    let reason: String
    let checked: Double

    var explanation: String {
        reason.replacingOccurrences(of: "api.anthropic.com：", with: "Claude Code 服务：")
            .replacingOccurrences(of: "claude.ai：", with: "Claude 网页：")
    }
}

struct GuardIncident: Identifiable {
    let start: GuardEvent
    var changes: [GuardEvent] = []
    var recovery: GuardEvent?

    var id: String { start.id }
    var restored: Bool { recovery != nil }
    var status: String {
        if restored { return "已恢复" }
        return start.code == .paused ? "手动暂停中" : "尚未恢复"
    }

    var duration: String? {
        guard let recovery else { return nil }
        let seconds = max(0, recovery.checked - start.checked)
        if seconds < 1 { return "不到 1 秒" }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.hour, .minute, .second]
        formatter.maximumUnitCount = 2
        formatter.unitsStyle = .full
        return formatter.string(from: seconds)
    }

    func timeRange(showDate: Bool) -> String {
        let startDate = Date(timeIntervalSince1970: start.checked)
        let includeDate = showDate || !Calendar.current.isDateInToday(startDate)
        let first = startDate.formatted(date: includeDate ? .abbreviated : .omitted, time: .standard)
        guard let recovery else { return first + " 开始" }
        let endDate = Date(timeIntervalSince1970: recovery.checked)
        let sameDay = Calendar.current.isDate(endDate, inSameDayAs: startDate)
        return first + " – " + endDate.formatted(date: sameDay ? .omitted : .abbreviated, time: .standard)
    }

    static func group(_ newestFirst: [GuardEvent]) -> [GuardIncident] {
        var history: [GuardIncident] = []
        var current: GuardIncident?
        for event in newestFirst.reversed() {
            if event.code == .ready {
                if var incident = current {
                    incident.recovery = event
                    history.append(incident)
                    current = nil
                }
            } else if current != nil {
                current?.changes.append(event)
            } else {
                current = GuardIncident(start: event)
            }
        }
        if let current { history.append(current) }
        return Array(history.reversed())
    }
}

private struct EventHistory: Decodable {
    let events: [GuardEvent]
}

private struct SavedBaseline: Decodable {
    let ip: String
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
    let baselineIPv4: String?
    let endpoints: [EndpointProbe]?
}

final class GuardMenu: NSObject, NSApplicationDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate, ObservableObject {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let pathMonitor = NWPathMonitor()
    private let statusURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/Claude Network Guard/status.json")
    private var backend: Process?
    private var timer: Timer?
    private var privacyTimer: Timer?
    @Published private(set) var privacyReport: PrivacyReport?
    @Published private(set) var privacyBusy = false
    @Published private(set) var privacyFailed = false
    @Published private(set) var privacyUnread = false
    private var dashboard: NSWindow?
    private var incidentWindow: NSWindow?
    @Published private var status: Status?
    @Published private var savedBaseline: String?
    @Published private(set) var anotherGuardRunning = false
    @Published private(set) var workerFailed = false
    @Published private(set) var events: [GuardEvent] = []
    @Published private(set) var report: [Diagnostic] = []
    @Published private(set) var reportFailed = false
    @Published private(set) var checking = false
    @Published private(set) var copiedCommand = false
    @Published var hideIP = true
    @Published private var requestedCheckAt: Date?
    @Published private(set) var publicAudit: PublicAudit?
    @Published private(set) var cliAudit: CLIAudit?
    @Published private(set) var auditingPublic = false
    @Published private(set) var auditFailed = false
    @Published private(set) var repairing = false
    @Published private(set) var repairResult: String?
    @Published private(set) var alertsEnabled = UserDefaults.standard.bool(forKey: "guardAlertsEnabled")
    @Published var english = UserDefaults.standard.bool(forKey: "dashboardEnglish") {
        didSet { UserDefaults.standard.set(english, forKey: "dashboardEnglish") }
    }
    private var requestingAlerts = false
    private var previousAlertCode: GuardCode?
    private var allowPublicThisSession = false
    private var networkGeneration = 0
    private var nextRestart = Date.distantPast

    private var script: URL? { Bundle.main.url(forResource: "guard", withExtension: "py") }
    private var auditScript: URL? { Bundle.main.url(forResource: "audit", withExtension: "py") }

    func tr(_ zh: String, _ en: String) -> String { english ? en : zh }

    var isHealthy: Bool { status?.allowed == true }
    var isReady: Bool { status != nil }
    var isPaused: Bool { status?.paused == true }
    var isRefreshing: Bool { checking || requestedCheckAt != nil }
    var code: GuardCode? { status?.code }
    var currentReason: String { status?.reason ?? "尚无有效的出口检查结果。" }
    var lastChecked: Date? { status.map { Date(timeIntervalSince1970: $0.checked) } }
    var browserResult: BrowserResult? { status?.webRTC }
    var baselineIPv4: String? { status?.baselineIPv4.flatMap { $0.isEmpty ? nil : $0 } ?? savedBaseline }
    var unavailableReason: String? {
        if anotherGuardRunning {
            return tr("另一个版本正在运行守护", "Another version is running the guard")
        }
        if workerFailed {
            return tr("后台守护启动失败", "Guard worker failed to start")
        }
        return nil
    }
    var incidents: [GuardIncident] { GuardIncident.group(events) }

    func endpoint(for host: String) -> EndpointProbe? {
        status?.endpoints?.first { $0.host == host }
    }

    func diagnostic(_ id: String) -> Diagnostic? {
        report.first { $0.id == id }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        item.menu = menu
        menu.delegate = self
        UNUserNotificationCenter.current().delegate = self
        refresh()
        showDashboard()
        checkNow()
        privacyTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            self?.checkPrivacy()
        }
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(checkPrivacy), name: NSWorkspace.didWakeNotification, object: nil
        )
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
        privacyTimer?.invalidate()
        timer?.invalidate()
        pathMonitor.cancel()
        if let backend, backend.isRunning { backend.terminate() }
    }

    private func refresh() {
        let decoder = JSONDecoder()
        let now = Date()
        let fileStatus: Status? = {
            guard let data = try? Data(contentsOf: statusURL),
                  let value = try? decoder.decode(Status.self, from: data),
                  (0..<220).contains(now.timeIntervalSince1970 - value.checked) else { return nil }
            return value
        }()
        let foreignOwner = fileStatus.map { $0.pid != backend?.processIdentifier && kill($0.pid, 0) == 0 } ?? false
        if anotherGuardRunning != foreignOwner { anotherGuardRunning = foreignOwner }

        let baselineURL = statusURL.deletingLastPathComponent().appendingPathComponent("baseline.json")
        let baseline = (try? Data(contentsOf: baselineURL))
            .flatMap { try? decoder.decode(SavedBaseline.self, from: $0).ip }
        if savedBaseline != baseline { savedBaseline = baseline }

        if !foreignOwner && backend?.isRunning != true && now >= nextRestart {
            startBackend()
        }
        if backend?.isRunning == true, let value = fileStatus, value.pid == backend?.processIdentifier {
            if status != value {
                status = value
                updateAlerts(value.code)
            }
            if workerFailed { workerFailed = false }
        } else if status != nil {
            status = nil
        }
        if let requestedCheckAt,
           lastChecked.map({ $0 >= requestedCheckAt }) == true || Date().timeIntervalSince(requestedCheckAt) >= 15 {
            self.requestedCheckAt = nil
        }
        let eventsURL = statusURL.deletingLastPathComponent().appendingPathComponent("events.json")
        if let bytes = try? Data(contentsOf: eventsURL),
           let history = try? JSONDecoder().decode(EventHistory.self, from: bytes), events != history.events {
            events = history.events
        }
        let symbol = isHealthy ? "checkmark.shield.fill" : isReady ? "xmark.shield.fill" : "shield"
        let tint = isHealthy ? NSColor.systemGreen : isReady ? NSColor.systemRed : NSColor.secondaryLabelColor
        let image = NSImage(systemSymbolName: symbol,
                            accessibilityDescription: status?.code.title ?? "正在检查俄勒冈线路")
        image?.isTemplate = false
        item.button?.image = image?.withSymbolConfiguration(
            .init(paletteColors: [tint]))
        item.button?.toolTip = status?.code.title ?? unavailableReason ?? "正在核对俄勒冈出口"
        let marker = privacyUnread || privacyFailed ? " •" : ""
        if item.button?.title != marker {
            item.length = marker.isEmpty ? NSStatusItem.squareLength : NSStatusItem.variableLength
            item.button?.imagePosition = .imageLeading
            item.button?.title = marker
        }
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
        worker.terminationHandler = { [weak self] process in
            DispatchQueue.main.async {
                guard let self, self.backend === process else { return }
                self.workerFailed = process.terminationStatus != 0 && process.terminationStatus != 75
            }
        }
        do {
            try worker.run()
            backend = worker
        } catch {
            backend = nil
            workerFailed = true
        }
    }

    @objc private func networkChanged() {
        networkGeneration += 1
        publicAudit = nil
        if let backend, backend.isRunning, status != nil {
            kill(backend.processIdentifier, SIGUSR1)
            status = nil
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        refresh()
        menu.removeAllItems()
        let summary = menu.addItem(withTitle: status?.code.title ?? unavailableReason ?? "正在核对俄勒冈出口",
                                   action: nil, keyEquivalent: "")
        summary.isEnabled = false
        menu.addItem(.separator())
        add("打开守护面板", #selector(showDashboard))
        add(privacyFailed ? "隐私检查暂不可用" : privacyUnread ? "● 隐私与版本有新记录" : "复查隐私与版本",
            #selector(openPrivacy), enabled: !privacyBusy)
        add("查看中断记录", #selector(showIncidents))
        add(isRefreshing ? "正在重新检测…" : "重新检测", #selector(checkNow), enabled: !isRefreshing)
        add("运行公网诊断", #selector(checkDashboard), enabled: !auditingPublic)
        let alerts = add("哨兵通知", #selector(toggleAlerts))
        alerts.state = alertsEnabled ? .on : .off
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
                contentRect: NSRect(x: 0, y: 0, width: 1120, height: 820),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered, defer: false
            )
            window.title = "Claude 网络守护"
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.appearance = NSAppearance(named: .darkAqua)
            window.isReleasedWhenClosed = false
            window.minSize = NSSize(width: 660, height: 510)
            window.contentView = NSHostingView(rootView: GuardDashboard(controller: self))
            window.center()
            dashboard = window
        }
        NSApp.activate(ignoringOtherApps: true)
        dashboard?.makeKeyAndOrderFront(nil)
    }

    @objc func showIncidents() {
        if incidentWindow == nil {
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 620, height: 460),
                styleMask: [.titled, .closable, .miniaturizable, .resizable],
                backing: .buffered, defer: false
            )
            window.title = "中断记录"
            window.isReleasedWhenClosed = false
            window.minSize = NSSize(width: 420, height: 320)
            window.contentView = NSHostingView(rootView: IncidentHistoryView(controller: self))
            window.center()
            incidentWindow = window
        }
        NSApp.activate(ignoringOtherApps: true)
        incidentWindow?.makeKeyAndOrderFront(nil)
    }

    @objc private func openPrivacy() {
        showDashboard()
        checkPrivacy()
        NotificationCenter.default.post(name: .init("guard.revealPrivacy"), object: nil)
    }

    func markPrivacyRead() {
        guard let event = privacyReport?.events.first else { return }
        UserDefaults.standard.set(event.time, forKey: "guardPrivacyReadAt")
        privacyUnread = false
    }

    @objc func checkPrivacy() {
        guard !privacyBusy else { return }
        privacyBusy = true
        PrivacyReport.run { [weak self] report in
            guard let self else { return }
            self.privacyBusy = false
            let firstFailure = !self.privacyFailed && report == nil
            self.privacyFailed = report == nil
            self.privacyReport = report
            if let last = report?.events.first {
                self.privacyUnread = report?.notify == true ||
                    last.time > UserDefaults.standard.integer(forKey: "guardPrivacyReadAt")
            } else if report != nil {
                self.privacyUnread = false
            }
            guard self.alertsEnabled, firstFailure || report?.notify == true else { return }
            let note = UNMutableNotificationContent()
            note.title = self.tr("Claude 隐私与版本", "Claude privacy and versions")
            note.body = report?.events.first?.title(self.english)
                ?? self.tr("隐私检查暂不可用，请查看面板。", "Privacy check unavailable. Check the dashboard.")
            note.sound = .default
            UNUserNotificationCenter.current().add(UNNotificationRequest(
                identifier: "privacy-" + UUID().uuidString, content: note, trigger: nil))
        }
    }

    @objc func checkNow() {
        checkPrivacy()
        guard let script, !isRefreshing else { return }
        showDashboard()
        copiedCommand = false
        checking = true
        reportFailed = false
        if let backend, backend.isRunning, status != nil {
            let requestedAt = Date()
            if kill(backend.processIdentifier, SIGHUP) == 0 { requestedCheckAt = requestedAt }
        }
        runPython(script, ["report"]) { [weak self] data in
            guard let self else { return }
            checking = false
            report = data.flatMap { try? JSONDecoder().decode([Diagnostic].self, from: $0) } ?? []
            reportFailed = report.isEmpty
        }
        if let auditScript {
            let url = URL(string: "https://example.com")!
            let browser = NSWorkspace.shared.urlForApplication(toOpen: url)
                .flatMap { Bundle(url: $0)?.bundleIdentifier }
            let arguments = browser.map { ["local", "--browser", $0] } ?? ["local"]
            runPython(auditScript, arguments) { [weak self] data in
                self?.cliAudit = data.flatMap { try? JSONDecoder().decode(CLIAudit.self, from: $0) }
            }
        }
    }

    private func runPython(_ script: URL, _ arguments: [String], secret: String? = nil,
                           completion: @escaping (Data?) -> Void) {
        let job = Process()
        let output = Pipe()
        job.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        job.arguments = ["-B", script.path] + arguments + (secret == nil ? [] : ["--key-stdin"])
        let input = secret.map { _ in Pipe() }
        if let input { job.standardInput = input }
        job.standardOutput = output
        job.standardError = FileHandle.nullDevice
        do {
            try job.run()
            if let input, let secret {
                try? input.fileHandleForWriting.write(contentsOf: Data(secret.utf8))
                try? input.fileHandleForWriting.close()
            }
        } catch {
            completion(nil)
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let bytes = output.fileHandleForReading.readDataToEndOfFile()
            job.waitUntilExit()
            let data = job.terminationStatus == 0 ? bytes : nil
            DispatchQueue.main.async { completion(data) }
        }
    }

    @objc func checkDashboard() {
        checkNow()
        guard let auditScript, !auditingPublic else { return }
        if !allowPublicThisSession {
            let alert = NSAlert()
            alert.messageText = tr("运行公网诊断", "Run public diagnostics")
            alert.informativeText = tr(
                "国内出口、Cloudflare、IP 情报、DNS 和 STUN 会连接外部检测服务。服务能看到请求的连接地址。保存的俄勒冈原始地址只用于本机比对。",
                "Route, IP intelligence, DNS and STUN services can see the connection address. The saved Oregon address is compared locally."
            )
            alert.addButton(withTitle: tr("运行公网诊断", "Run public checks"))
            alert.addButton(withTitle: tr("仅本机检测", "Local checks only"))
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            allowPublicThisSession = true
        }
        auditFailed = false
        auditingPublic = true
        let generation = networkGeneration
        runPython(auditScript, ["public"], secret: riskCredential()) { [weak self] data in
            guard let self else { return }
            auditingPublic = false
            guard generation == networkGeneration else { return }
            publicAudit = data.flatMap { try? JSONDecoder().decode(PublicAudit.self, from: $0) }
            auditFailed = publicAudit == nil
        }
    }

    private var credentialQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "local.claude-network-guard.ipapi",
            kSecAttrAccount as String: "ipapi.is"
        ]
    }

    private func riskCredential() -> String? {
        var query = credentialQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func configureRiskCredential() {
        let alert = NSAlert()
        alert.messageText = tr("补充 IP 情报", "Additional IP intelligence")
        alert.informativeText = tr(
            "ipapi.is 密钥保存在本机钥匙串，用于补充爬虫和滥用标记。留空保存可移除密钥。",
            "An ipapi.is key stored in your local Keychain can supply crawler and abuse flags. Save an empty field to remove it."
        )
        let input = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 330, height: 24))
        input.placeholderString = "ipapi.is API key"
        alert.accessoryView = input
        alert.window.initialFirstResponder = input
        alert.addButton(withTitle: tr("保存", "Save"))
        alert.addButton(withTitle: tr("取消", "Cancel"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let query = credentialQuery as CFDictionary
        let key = input.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard key.utf8.count <= 512 else {
            show(tr("密钥过长", "Key is too long"), tr("请核对 ipapi.is API 密钥。", "Check your ipapi.is API key."))
            return
        }
        let status: OSStatus
        if key.isEmpty {
            let deleted = SecItemDelete(query)
            status = deleted == errSecItemNotFound ? errSecSuccess : deleted
        } else {
            let attributes = [kSecValueData as String: Data(key.utf8)]
            let updated = SecItemUpdate(query, attributes as CFDictionary)
            status = updated == errSecItemNotFound
                ? SecItemAdd(credentialQuery.merging(attributes) { _, value in value } as CFDictionary, nil)
                : updated
        }
        if status != errSecSuccess {
            show(tr("无法更新钥匙串", "Could not update Keychain"),
                 tr("请检查 macOS 钥匙串权限。", "Check your macOS Keychain permissions."))
        } else {
            checkDashboard()
        }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    func repairConnection() {
        guard let auditScript, !repairing else { return }
        let alert = NSAlert()
        alert.messageText = tr("一键修复 Shadowrocket", "Repair Shadowrocket")
        alert.informativeText = tr(
            "确认保存的俄勒冈配置后，尝试重新连接 Shadowrocket，再核对 Claude 的两个出口。",
            "Verify the saved Oregon profile, reconnect the Shadowrocket tunnel if needed, then check both Claude endpoints."
        )
        alert.addButton(withTitle: tr("修复并复检", "Repair and recheck"))
        alert.addButton(withTitle: tr("取消", "Cancel"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        repairing = true
        repairResult = nil
        runPython(auditScript, ["repair"]) { [weak self] data in
            guard let self else { return }
            repairing = false
            repairResult = data.flatMap { try? JSONDecoder().decode(AuditRepair.self, from: $0) }?.state ?? "manual"
            checkNow()
        }
    }

    @objc func toggleAlerts() {
        if alertsEnabled {
            alertsEnabled = false
            UserDefaults.standard.set(false, forKey: "guardAlertsEnabled")
            return
        }
        guard !requestingAlerts else { return }
        requestingAlerts = true
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] allowed, _ in
            DispatchQueue.main.async {
                guard let self else { return }
                self.requestingAlerts = false
                self.alertsEnabled = allowed
                UserDefaults.standard.set(allowed, forKey: "guardAlertsEnabled")
                if !allowed {
                    self.show(self.tr("哨兵通知未开启", "Sentinel alerts are off"),
                              self.tr("可在系统设置的通知页面授权。", "Grant access in System Settings, under Notifications."))
                }
            }
        }
    }

    private func updateAlerts(_ code: GuardCode) {
        let previous = previousAlertCode
        previousAlertCode = code
        guard alertsEnabled, code != previous else { return }
        let body: String
        switch code {
        case .ready:
            guard previous != nil else { return }
            body = tr("已核对原俄勒冈出口，受保护会话可以联网。", "The Oregon exit is verified. Protected sessions can connect.")
        case .tunnel, .tunnelUnknown, .address, .probe, .rules, .baseline:
            body = tr(code.title, "Protected sessions are blocked. See the dashboard for details.")
        case .networkChange, .paused:
            return
        }
        let content = UNMutableNotificationContent()
        content.title = tr("Claude 网络守护", "Claude Network Guard")
        content.body = body
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(
            identifier: UUID().uuidString, content: content, trigger: nil
        ))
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

private struct DashboardBadge: View {
    let title: String
    let color: Color

    var body: some View {
        Text(title)
            .font(.caption.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(color.opacity(0.11), in: Capsule())
            .overlay(Capsule().strokeBorder(color.opacity(0.23)))
            .fixedSize()
    }
}

private struct DashboardCard<Content: View>: View {
    let title: String
    let icon: String
    var accent: Color? = nil
    var minimumHeight: CGFloat = 0
    @ViewBuilder let content: Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(accent ?? Color(white: 0.77))
                .accessibilityAddTraits(.isHeader)
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: minimumHeight, alignment: .topLeading)
        .background {
            shape.fill(.ultraThinMaterial)
            shape.fill((accent ?? .white).opacity(accent == nil ? 0.035 : 0.06))
        }
        .overlay(shape.strokeBorder((accent ?? .white).opacity(accent == nil ? 0.11 : 0.24)))
    }
}

private struct DashboardButton: ButtonStyle {
    var critical = false
    @Environment(\.isEnabled) private var enabled

    @ViewBuilder
    func makeBody(configuration: Configuration) -> some View {
        let label = configuration.label
            .font(.subheadline.weight(.semibold))
            .fixedSize()
            .padding(.horizontal, 11)
            .padding(.vertical, 7)
            .foregroundStyle(Color.white.opacity(enabled ? 0.93 : 0.42))
            .background((critical && enabled ? Color(red: 0.69, green: 0.16, blue: 0.22) : .white)
                .opacity(critical && enabled ? 1 : 0.075), in: Capsule())
            .overlay(Capsule().strokeBorder(.white.opacity(0.13)))
            .opacity(configuration.isPressed ? 0.74 : 1)
        #if compiler(>=6.2)
        if #available(macOS 26.0, *), !critical {
            label.glassEffect(.regular.interactive(enabled), in: Capsule())
        } else {
            label
        }
        #else
        label
        #endif
    }
}

struct GuardDashboard: View {
    @ObservedObject var controller: GuardMenu

    private let green = Color(red: 0.32, green: 0.88, blue: 0.67)
    private let blue = Color(red: 0.53, green: 0.75, blue: 1)
    private let amber = Color(red: 1, green: 0.75, blue: 0.39)
    private let red = Color(red: 1, green: 0.46, blue: 0.49)

    private var statusTint: Color {
        if controller.isHealthy { return green }
        if controller.isPaused { return amber }
        if controller.isReady { return red }
        return blue
    }


    private func tr(_ zh: String, _ en: String) -> String { controller.tr(zh, en) }

    private var unknown: String { tr("未知", "Unknown") }
    private var pending: String {
        if controller.auditingPublic { return tr("检测中", "Checking") }
        if controller.auditFailed { return tr("检测失败", "Check failed") }
        return tr("点「重新检测」", "Click Refresh")
    }
    private var intelligence: AuditIntelligence? {
        guard let data = controller.publicAudit?.intelligence, let address = data.address,
              address == controller.baselineIPv4, data.state == "matched" else { return nil }
        return data
    }
    private var statusLabel: String {
        if controller.isHealthy { return tr("已放行", "Allowed") }
        if controller.isPaused { return tr("手动暂停", "Paused") }
        if controller.isReady { return tr("保护阻断", "Blocked") }
        if controller.anotherGuardRunning { return tr("等待切换", "Waiting to switch") }
        if controller.workerFailed { return tr("未启动", "Offline") }
        return tr("核对中", "Checking")
    }

    var body: some View {
        GeometryReader { geometry in
            let columns = Array(repeating: GridItem(.flexible(), spacing: 12, alignment: .top),
                                count: geometry.size.width >= 870 ? 3 : 2)
            VStack(spacing: 0) {
                toolbar
                Divider().opacity(0.6)
                ScrollViewReader { reader in
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        statusCard
                        LazyVGrid(columns: columns, alignment: .leading, spacing: 12) {
                            routeCard(tr("国内出口 IPv4", "Domestic exit IPv4"), icon: "globe.asia.australia",
                                      result: controller.publicAudit?.domestic)
                            routeCard(tr("Cloudflare 出口 IP", "Cloudflare exit IP"), icon: "cloud.fill",
                                      result: controller.publicAudit?.cloudflare)
                            claudeCard
                            scoreCard
                            ipDetailsCard
                            ipRiskCard
                            latencyCard
                            dnsCard
                            udpCard
                        }
                        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12, alignment: .top), count: 2),
                                  alignment: .leading, spacing: 12) {
                            cliCard
                            hostCard
                        }
                        PrivacyPanel(report: controller.privacyReport, english: controller.english,
                                     busy: controller.privacyBusy, failed: controller.privacyFailed,
                                     unread: controller.privacyUnread, scan: controller.checkPrivacy,
                                     acknowledge: controller.markPrivacyRead).id("privacy")
                        history
                        details
                    }
                    .padding(20)
                    .frame(maxWidth: 1260)
                    .frame(maxWidth: .infinity)
                }
                .onReceive(NotificationCenter.default.publisher(for: .init("guard.revealPrivacy"))) { _ in
                    reader.scrollTo("privacy", anchor: .top)
                }
                }
            }
        }
        .background {
            LinearGradient(
                colors: [
                    Color(red: 0.065, green: 0.115, blue: 0.18),
                    Color(red: 0.060, green: 0.073, blue: 0.133),
                    Color(red: 0.105, green: 0.102, blue: 0.19),
                ],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
            .ignoresSafeArea()
        }
        .preferredColorScheme(.dark)
        .environment(\.locale, Locale(identifier: controller.english ? "en" : "zh-Hans"))
    }

    private var toolbar: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 11) {
                toolbarTitle
                Spacer(minLength: 10)
                toolbarActions
            }
            VStack(alignment: .leading, spacing: 9) {
                toolbarTitle
                toolbarActions
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.ultraThinMaterial)
    }

    private var toolbarTitle: some View {
        HStack(spacing: 8) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(blue)
                .frame(width: 30, height: 30)
                .background(blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("Claude 网络守护", "Claude Network Guard"))
                    .font(.headline.weight(.semibold))
                if let date = controller.lastChecked {
                    Text(tr("上次核对 ", "Last check ") + date.formatted(date: .omitted, time: .standard))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
        .fixedSize()
    }

    private var toolbarActions: some View {
        HStack(spacing: 7) {
            Button(action: controller.toggleAlerts) {
                Label(controller.alertsEnabled ? tr("哨兵通知开", "Alerts on") : tr("哨兵通知关", "Alerts off"),
                      systemImage: controller.alertsEnabled ? "bell.badge" : "bell.slash")
            }
            .buttonStyle(DashboardButton())
            .help(tr("开关异常通知。固定俄勒冈守护持续运行。", "Toggle alerts. The Oregon network guard stays active."))
            Button {
                controller.hideIP.toggle()
            } label: {
                Label(controller.hideIP ? tr("已隐藏 IP", "IP hidden") : tr("隐藏 IP", "Hide IP"),
                      systemImage: controller.hideIP ? "eye.slash" : "eye")
            }
            .buttonStyle(DashboardButton())
            Button(action: controller.togglePause) {
                Label(controller.isPaused ? tr("恢复 CLI 联网", "Resume CLI") : tr("切断 CLI 联网", "Cut CLI"),
                      systemImage: controller.isPaused ? "wifi" : "wifi.slash")
            }
            .buttonStyle(DashboardButton(critical: !controller.isPaused))
            .disabled(!controller.isReady)
            .help(tr("仅通过保护命令启动的本机会话", "Local sessions started with the protected command"))
            Button(action: controller.repairConnection) {
                Label(controller.repairing ? tr("修复中", "Repairing") : tr("一键修复", "Repair"), systemImage: "wand.and.stars")
            }
            .buttonStyle(DashboardButton())
            .disabled(controller.repairing)
            Button(action: controller.checkDashboard) {
                Label(controller.auditingPublic || controller.isRefreshing ? tr("检测中", "Checking")
                      : tr("重新检测", "Refresh"), systemImage: "arrow.clockwise")
            }
            .buttonStyle(DashboardButton())
            .disabled(controller.auditingPublic || controller.isRefreshing)
            Button {
                controller.english.toggle()
            } label: {
                Label(controller.english ? "中文" : "EN", systemImage: "globe")
            }
            .buttonStyle(DashboardButton())
            .help(tr("切换至英语", "Switch to Chinese"))
        }
    }

    private var statusCard: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: controller.isHealthy ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(statusTint)
                .frame(width: 42, height: 42)
                .background(statusTint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 9) {
                    Text(controller.unavailableReason ?? tr(controller.code?.title ?? "正在核对俄勒冈线路", "Fixed Oregon exit"))
                        .font(.headline.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    DashboardBadge(title: statusLabel, color: statusTint)
                }
                Text(statusDetail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button(action: controller.copyLaunch) {
                Label(tr("复制保护启动命令", "Copy protected launch"), systemImage: "terminal")
            }
            .buttonStyle(DashboardButton())
            .disabled(!controller.isHealthy)
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(statusTint.opacity(0.065), in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(statusTint.opacity(0.26)))
    }

    private var statusDetail: String {
        if controller.anotherGuardRunning {
            return tr("旧版仍负责当前连接。退出旧版后，对齐版会自动接管并核对俄勒冈出口。",
                      "The other version still owns the active connections. Quit it to let this version verify Oregon and take over.")
        }
        if controller.workerFailed {
            return tr("后台会自动重试。可暂时查看本机俄勒冈基准。", "The worker will retry. The saved Oregon baseline is available below.")
        }
        if controller.copiedCommand && controller.isHealthy {
            return tr("命令已复制，粘贴到本机终端启动受保护会话。", "Paste the copied command in Terminal to start a protected session.")
        }
        switch controller.repairResult {
        case "reconnected":
            return tr("Shadowrocket 已重新连接，守护正在复核俄勒冈。", "Shadowrocket reconnected. The guard will verify the Oregon exit.")
        case "already_connected":
            return tr("Shadowrocket 已在线，已请求出口复检。", "Shadowrocket is online. A recheck was requested.")
        case "check_profile":
            return tr("当前无法验证固定俄勒冈配置，请在 Shadowrocket 核对。", "Verify the saved Oregon profile in Shadowrocket.")
        case "manual":
            return tr("自动重连未完成，请在 Shadowrocket 手动连接。", "Automatic reconnection did not complete. Open Shadowrocket to connect.")
        default:
            break
        }
        return tr(controller.code?.guidance ?? "出口核对通过后，即可启动受保护的会话。",
                  "Both Claude endpoints must match the saved Oregon IPv4 before the protected CLI can connect.")
    }

    private func routeCard(_ title: String, icon: String, result: AuditExit?) -> some View {
        DashboardCard(title: title, icon: icon, minimumHeight: 137) {
            HStack {
                addressText(result?.address)
                Spacer(minLength: 2)
                copyAddress(result?.address)
            }
            caption(result.map { $0.address == nil ? tr("探针未返回地址", "No address returned")
                : [$0.location, $0.source].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ") } ?? pending)
        }
    }

    private var claudeCard: some View {
        let api = controller.endpoint(for: "api.anthropic.com")
        let web = controller.endpoint(for: "claude.ai")
        let address = api?.address ?? web?.address
        let verified = api?.code == .ready && web?.code == .ready && api?.address == web?.address
        return DashboardCard(title: tr("Claude AI 出口 IP", "Claude AI exit IP"), icon: "sparkles",
                             accent: green, minimumHeight: 137) {
            HStack {
                addressText(address)
                Spacer(minLength: 2)
                copyAddress(address)
            }
            caption(tr("俄勒冈基准 ", "Oregon baseline ") + displayedAddress(controller.baselineIPv4))
            if address != nil && !verified {
                caption(tr("仅显示已测出口，双入口尚未同时通过。", "Showing an observed exit. Both endpoints still need to pass."))
            }
            DisclosureGroup(tr("网页和 API 核验", "Web and API verification")) {
                guardEndpoint(api, host: "api.anthropic.com")
                guardEndpoint(web, host: "claude.ai")
            }
            .font(.caption)
        }
    }

    private func guardEndpoint(_ probe: EndpointProbe?, host: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            metric(host, displayedAddress(probe?.address))
            if let probe {
                caption(["\(probe.durationMs.formatted(.number.grouping(.never))) ms", probe.reason].compactMap { $0 }.joined(separator: " · "))
            }
        }
        .padding(.top, 4)
    }

    private func displayedAddress(_ address: String?) -> String {
        guard let address else { return "—" }
        if !controller.hideIP { return address }
        if address.contains(":") { return address.split(separator: ":").prefix(2).joined(separator: ":") + ":*" }
        let segments = address.split(separator: ".")
        return segments.count == 4 ? segments.prefix(2).joined(separator: ".") + ".*.*" : "—"
    }

    private func addressText(_ address: String?) -> some View {
        Text(displayedAddress(address))
            .font(.system(size: 23, weight: .semibold, design: .monospaced))
            .foregroundStyle(address == nil ? Color.secondary : Color.primary)
            .lineLimit(1)
            .minimumScaleFactor(0.65)
    }

    @ViewBuilder
    private func copyAddress(_ address: String?) -> some View {
        if let address {
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(displayedAddress(address), forType: .string)
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .help(tr("复制当前显示的地址", "Copy displayed address"))
            .accessibilityLabel(tr("复制地址", "Copy address"))
        }
    }

    private var scoreCard: some View {
        let score = intelligence?.score
        let color = score.map { $0 >= 85 ? green : $0 >= 60 ? amber : red } ?? .secondary
        return DashboardCard(title: tr("信任评分", "Trust score"), icon: "gauge.with.dots.needle.67percent", minimumHeight: 190) {
            HStack(spacing: 8) {
                Text(score.map(String.init) ?? "—")
                    .font(.system(size: 36, weight: .bold, design: .rounded).monospacedDigit())
                    .foregroundStyle(color)
                if score != nil {
                    DashboardBadge(title: tr("估算", "Estimated"), color: color)
                }
            }
            if let score {
                GeometryReader { geometry in
                    Capsule()
                        .fill(LinearGradient(colors: [red, .orange, .yellow, green],
                                             startPoint: .leading, endPoint: .trailing))
                        .overlay(alignment: .leading) {
                            Circle()
                                .fill(.white)
                                .frame(width: 12, height: 12)
                                .offset(x: max(0, geometry.size.width - 12) * Double(score) / 100)
                        }
                }
                .frame(height: 7)
                .padding(.vertical, 4)
                .accessibilityHidden(true)
                if intelligence?.cached == true, let sampled = intelligence?.sampled {
                    caption(tr("情报暂未刷新，上次采样 ", "Last available sample ") +
                            Date(timeIntervalSince1970: sampled).formatted(date: .omitted, time: .shortened))
                } else {
                    caption(tr("基于外部情报的网络与安全标记。", "Derived from provider network and risk flags."))
                }
            } else {
                caption(intelligenceStatus)
            }
            metric(tr("Claude 出口地区", "Claude exit region"),
                   controller.isHealthy ? tr("美国 (US)", "United States (US)") : unknown)
            if intelligence != nil && !controller.isHealthy {
                caption(tr("以上为俄勒冈基准地址的情报。当前线路仍待核验。",
                           "Intelligence for the Oregon baseline. The current route still needs verification."))
            }
        }
    }

    private var intelligenceStatus: String {
        if controller.anotherGuardRunning { return tr("等待新版接管守护。", "Waiting for the updated guard to take over.") }
        guard let report = controller.publicAudit else { return pending }
        if report.intelligence.state == "different_exit" {
            return tr("情报请求的出口与 Claude 不同。", "The intelligence request used a different exit.")
        }
        if controller.isHealthy && report.claudeAddress == nil {
            return tr("出口已核验。重新检测可更新 IP 情报。", "Exit verified. Refresh to load IP intelligence.")
        }
        if !controller.isHealthy {
            return tr("等待 Claude 俄勒冈出口通过核验。", "Waiting for the Claude Oregon exit to be verified.")
        }
        return tr("情报数据不足或服务未响应。", "Intelligence data is incomplete or unavailable.")
    }

    private var ipDetailsCard: some View {
        let data = intelligence
        let city = [data?.region, data?.city].compactMap { $0 }.joined(separator: " · ")
        return DashboardCard(title: tr("出口 IP 属性", "Exit IP properties"), icon: "building.2", minimumHeight: 190) {
            metric(tr("国家／地区", "Country / region"), data?.country ??
                   (controller.isHealthy ? tr("美国 (US)", "United States (US)") : unknown))
            metric(tr("城市", "City"), city.isEmpty ? unknown : city)
            metric(tr("IP 属性", "Network type"), data?.networkType.map {
                $0 == "hosting" ? tr("机房网络", "Hosting") : $0 == "non_hosting" ? tr("未标记为机房", "Not flagged as hosting") : $0
            } ?? unknown)
            metric("ASN", data?.asn ?? unknown)
            metric(tr("运营商", "Organization"), data?.organization ?? unknown)
        }
    }

    private var ipRiskCard: some View {
        let fields = [("vpn", "VPN"), ("proxy", tr("代理", "Proxy")), ("tor", "Tor"),
                      ("crawler", tr("爬虫", "Crawler")), ("abuse", tr("滥用记录", "Abuse history"))]
        return DashboardCard(title: tr("IP 安全检测", "IP security checks"), icon: "lock.shield", minimumHeight: 190) {
            ForEach(fields, id: \.0) { field in
                let value = intelligence?.risks?[field.0] ?? nil
                HStack {
                    caption(field.1)
                    Spacer()
                    Text(value.map { $0 ? tr("检出", "Flagged") : tr("未标记", "Unflagged") } ?? unknown)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(value == true ? amber : value == false ? green : .secondary)
                }
            }
            Button(tr("补充情报源", "Additional source"), action: controller.configureRiskCredential)
                .buttonStyle(.link)
        }
    }

    private var latencyCard: some View {
        DashboardCard(title: tr("服务延迟", "Service latency"), icon: "waveform.path.ecg", minimumHeight: 178) {
            if let report = controller.publicAudit {
                ForEach(report.latency) { target in
                    HStack(spacing: 5) {
                        caption(target.host)
                        Spacer(minLength: 4)
                        if let status = target.status, let ms = target.durationMs {
                            DashboardBadge(title: "\(status)", color: status < 400 ? green : blue)
                                .help("HTTP \(status)")
                            Text("\(ms.formatted(.number.grouping(.never))) ms")
                                .font(.caption.monospacedDigit())
                        } else {
                            caption(tr("无响应", "No response"))
                        }
                    }
                }
                caption(tr("通过 Shadowrocket 探测 HTTP 响应。", "HTTP response timing via Shadowrocket."))
            } else {
                caption(pending)
            }
        }
    }

    private var dnsCard: some View {
        let dns = controller.publicAudit?.dns
        return DashboardCard(title: tr("DNS 泄漏", "DNS leak check"), icon: "magnifyingglass", minimumHeight: 178) {
            if let dns {
                let resolverSeen = dns.resolver != nil
                DashboardBadge(title: dns.state == "domestic_resolver" ? tr("发现国内解析器", "Domestic resolver observed")
                               : resolverSeen ? tr("已观测解析器", "Resolver observed") : tr("未判定", "Inconclusive"),
                               color: dns.state == "domestic_resolver" ? amber : resolverSeen ? blue : .secondary)
                metric("Fake-IP", dns.fakeIP.map { $0 ? tr("已接管", "Active") : tr("未见接管", "Not observed") } ?? unknown)
                let resolvers = dns.resolvers ?? [dns.resolver].compactMap { $0 }
                metric(tr("DNS 出口", "Resolver IP"), resolvers.map(displayedAddress).joined(separator: " · "))
                metric(tr("解析器归属", "Resolver location"), dns.organization ?? unknown)
                if let source = dns.source {
                    caption(tr("观测源 ", "Observed by ") + source)
                }
            } else {
                caption(pending)
            }
            if let report = controller.diagnostic("dns") {
                metric(tr("系统首选解析器", "System resolver"),
                       report.state == "tunnel" ? "Shadowrocket" : tr("待核对", "Needs review"))
            }
        }
    }

    private var udpCard: some View {
        let data = controller.publicAudit?.udp
        return DashboardCard(title: tr("WebRTC / UDP 泄漏", "WebRTC / UDP leak check"), icon: "dot.radiowaves.left.and.right", minimumHeight: 178) {
            if let data {
                let match = data.state == "matched" && controller.isHealthy
                let differs = ["different", "multiple"].contains(data.state)
                let label = match ? tr("与 Claude 出口一致", "Matches Claude exit")
                    : data.state == "multiple" ? tr("发现多个 UDP 出口", "Multiple UDP exits")
                    : data.state == "different" ? tr("与 Claude 出口不同", "Differs from Claude exit")
                    : data.addresses.isEmpty ? tr("STUN 无有效响应", "No valid STUN reply")
                    : tr("等待 Claude 出口比对", "Awaiting Claude comparison")
                DashboardBadge(title: label, color: match ? green : differs ? amber : .secondary)
                metric(tr("STUN 响应", "STUN responses"), "\(data.replies) / \(data.total)")
                metric(tr("UDP 出口", "UDP exit"), data.addresses.map(displayedAddress).joined(separator: " · "))
            } else {
                caption(pending)
            }
            let result = browserFinding
            caption(tr(result.result, controller.browserResult.map { $0.state == "aligned" ? "Browser exit matched" : "Browser check recorded" }
                       ?? "Browser pending"))
            Button(tr("在浏览器检测", "Check in browser"), action: controller.openWebRTC)
                .buttonStyle(.link)
                .disabled(!controller.isReady)
        }
    }

    private var cliCard: some View {
        let cli = controller.cliAudit
        return DashboardCard(title: "Claude Code CLI", icon: "terminal", minimumHeight: 185) {
            if let cli {
                metric(tr("版本", "Version"), cli.version ?? (cli.path == nil ? tr("未找到", "Not found") : unknown))
                metric(tr("路径", "Path"), cli.path ?? "—")
                metric(tr("安装方式", "Install method"), cli.installedVia ?? unknown)
                metric(tr("发现的安装", "Installations"), cli.installations > 1
                       ? tr("\(cli.installations) 处 · 可能冲突", "\(cli.installations) · possible conflict") : String(cli.installations))
                metric(tr("登录及进程", "Sign-in and processes"),
                       (cli.cachedAccount ? tr("有账号缓存", "Cached account") : tr("无账号缓存", "No cached account"))
                       + " · " + tr("\(cli.running) 个运行中", "\(cli.running) running"))
                metric(tr("用户／设备摘要", "User / device digest"),
                       [cli.userDigest, cli.machineDigest].compactMap { $0 }.joined(separator: " · "))
                metric(tr("环境变量覆盖", "Environment overrides"),
                       cli.overrides.isEmpty ? tr("未发现", "None observed") : cli.overrides.joined(separator: ", "))
            } else {
                caption(tr("等候本机 CLI 体检", "Waiting for the local CLI audit"))
            }
        }
    }

    private var hostCard: some View {
        DashboardCard(title: tr("本机环境", "Local environment"), icon: "desktopcomputer", minimumHeight: 185) {
            let tunnel = controller.diagnostic("tunnel")
            metric("Shadowrocket / TUN", tunnel.map { $0.state == "on" ? tr("在线", "Online")
                   : $0.state == "off" ? tr("断开", "Disconnected") : unknown } ?? unknown)
            metric(tr("俄勒冈配置", "Oregon profile"),
                   controller.diagnostic("rules")?.state == "matched" ? tr("已匹配", "Matched") : tr("待确认", "Needs verification"))
            metric(tr("系统时区", "System time zone"), controller.diagnostic("time")?.value ?? TimeZone.current.identifier)
            metric(tr("出口时区", "Exit time zone"), intelligence?.timezone ?? unknown)
            metric(tr("系统语言", "System language"), Locale.preferredLanguages.first ?? unknown)
            metric(tr("浏览器语言", "Browser languages"), controller.cliAudit?.browserLanguage ?? unknown)
            metric(tr("本机 IPv6", "Local IPv6"), controller.diagnostic("ipv6").map {
                $0.state == "present" ? tr("有公网地址", "Public address present")
                : $0.state == "absent" ? tr("未发现公网地址", "No public address observed") : unknown
            } ?? unknown)
            Button(tr("打开 Shadowrocket", "Open Shadowrocket"), action: controller.openShadowrocket)
                .buttonStyle(.link)
        }
    }

    private func metric(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            caption(label)
            Spacer(minLength: 6)
            Text(value.isEmpty ? "—" : value)
                .font(.caption.weight(.medium))
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
                .textSelection(.enabled)
        }
    }

    private func caption(_ value: String) -> some View {
        Text(value)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var history: some View {
        DashboardCard(title: tr("最近一次中断", "Most recent interruption"), icon: "clock.arrow.circlepath") {
            if let recent = controller.incidents.first {
                IncidentSummary(incident: recent, showDate: false)
            } else {
                Text(tr("暂无中断记录", "No recorded interruption")).font(.callout).foregroundStyle(.secondary)
            }
        }
        .overlay(alignment: .topTrailing) {
            Button(tr("查看中断记录", "View incident history"), action: controller.showIncidents)
                .buttonStyle(.link)
                .padding(16)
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
            DisclosureGroup(tr("本机检查结果", "Local diagnostics")) {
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
            DisclosureGroup(tr("技术信息", "Technical details")) {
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
            return Finding(title: "Claude 固定线路", result: "已设为俄勒冈",
                           impact: "俄勒冈掉线时，Claude 不会自动切换到别的节点。")
        case ("rules", "different"):
            return Finding(title: "Claude 固定线路", result: "需要选回俄勒冈配置",
                           impact: "在 Shadowrocket 选回俄勒冈断流熔断配置。", attention: true)
        case ("rules", _):
            return Finding(title: "Claude 固定线路",
                           result: controller.isHealthy ? "已实测俄勒冈出口" : "尚未确认俄勒冈",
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
            return Finding(title: title, result: "上次与俄勒冈一致", impact: "\(date) 的测试结果。更换浏览器或网络后可重新检测。")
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

private struct IncidentSummary: View {
    let incident: GuardIncident
    let showDate: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(incident.timeRange(showDate: showDate))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer(minLength: 8)
                Text(incident.duration.map { "\(incident.status) · 中断 \($0)" } ?? incident.status)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(incident.restored ? Color.secondary : Color.red)
            }
            Text(incident.start.explanation)
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct IncidentHistoryView: View {
    @ObservedObject var controller: GuardMenu

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if controller.incidents.isEmpty {
                    Text("暂无中断记录").foregroundStyle(.secondary)
                }
                ForEach(controller.incidents) { incident in
                    VStack(alignment: .leading, spacing: 6) {
                        IncidentSummary(incident: incident, showDate: true)
                        if !incident.changes.isEmpty {
                            DisclosureGroup("查看期间的其他原因") {
                                VStack(alignment: .leading, spacing: 5) {
                                    ForEach(incident.changes) { event in
                                        Text(Date(timeIntervalSince1970: event.checked).formatted(date: .omitted, time: .standard)
                                             + "  " + event.explanation)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                    }
                                }
                                .padding(.vertical, 6)
                            }
                            .padding(.horizontal, 12)
                        }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

@main
enum ClaudeNetworkGuardApp {
    static func main() {
        let app = NSApplication.shared
        let delegate = GuardMenu()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}

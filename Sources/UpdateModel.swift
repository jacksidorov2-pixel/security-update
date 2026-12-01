import Foundation
import Combine
import AppKit

enum UpdateQuestion: String {
    case network, mode, confirm
}

@MainActor
final class UpdateModel: ObservableObject {
    @Published private(set) var stage = 0
    @Published private(set) var question: UpdateQuestion?
    @Published private(set) var running = false
    @Published private(set) var finished = false
    @Published private(set) var host = Host.current().localizedName ?? "Этот Mac"
    @Published private(set) var user = NSUserName()
    @Published private(set) var osBefore = ProcessInfo.processInfo.operatingSystemVersionString
    @Published private(set) var osAfter = ""
    @Published private(set) var target = ""
    @Published private(set) var version = "1.2.0-gui.1"
    @Published private(set) var osCount: Int?
    @Published private(set) var appCount: Int?
    @Published private(set) var mode = "not_selected"
    @Published private(set) var candidates: [String] = []
    @Published private(set) var warnings: [String] = []
    @Published private(set) var lines: [String] = []
    @Published private(set) var installing = ""
    @Published private(set) var authorization = ""
    @Published private(set) var detail = ""
    @Published private(set) var osStatus = ""
    @Published private(set) var appStatus = ""
    @Published private(set) var errors = 0
    @Published private(set) var manual = 0
    @Published private(set) var report = "not_sent"
    @Published private(set) var exitCode: Int?
    @Published private(set) var logPath = ""
    @Published private(set) var startError = ""
    let demo = ProcessInfo.processInfo.arguments.contains("--demo") || ProcessInfo.processInfo.arguments.contains("--demo-clean")
    let demoClean = ProcessInfo.processInfo.arguments.contains("--demo-clean")
    private var started = false
    private var process: Process?
    private var input: Pipe?
    private var session = ""

    var busy: Bool { running && question == nil }
    var outcomeTitle: String {
        if !startError.isEmpty { return "Не удалось запустить проверку" }
        switch detail {
        case "no_updates_available": return "Обновлений не найдено"
        case "no_eligible_updates": return "Подходящих обновлений нет"
        case "no_eligible_updates_manual_review": return "Нужна ручная проверка"
        case "manual_review_or_restart_required": return "Требуется завершение обновления"
        case "cancelled": return "Обновление отменено"
        case "commands_completed": return "Команды обновления выполнены"
        case "interrupted": return "Проверка прервана"
        default: return exitCode == 0 ? "Проверка завершена" : "Обнаружены ошибки"
        }
    }
    var outcomeBody: String {
        if !startError.isEmpty { return startError }
        switch detail {
        case "no_updates_available": return "В проверенных источниках нет доступных обновлений. Установка не запускалась."
        case "no_eligible_updates": return "Найденные позиции не подходят выбранному режиму. Они не устанавливались."
        case "no_eligible_updates_manual_review": return "Автоматических кандидатов нет. Посмотрите инструкции по ручной проверке ниже."
        case "manual_review_or_restart_required": return "Некоторые действия требуют ручного подтверждения, повторной проверки или перезагрузки."
        case "cancelled": return "Установка не была запущена."
        case "commands_completed": return "Команды завершились. Устранение CVE подтверждается повторной инвентаризацией Lansweeper."
        case "interrupted": return "Операция была прервана; проверьте состояние устройства."
        default: return "Проверьте журнал и рекомендации. Код завершения: \(exitCode.map(String.init) ?? "не получен")."
        }
    }
    var modeTitle: String {
        switch mode {
        case "minor": return "Текущая ветка"
        case "full": return "Полное обновление"
        case "not_required": return "Обновление приложений"
        default: return "Не выбран"
        }
    }
    var reportTitle: String {
        if demo { return "Демо — ничего не отправлено" }
        switch report {
        case "sent": return "Отчёт передан в ИБ"
        case "failed": return "Отчёт не доставлен"
        case "pending": return "Отправка отчёта…"
        default: return "Отчёт не отправлялся"
        }
    }

    func start() {
        guard !started else { return }
        started = true
        if demo { startDemo(); return }
        guard let backend = Bundle.main.url(forResource: "macos-security-update", withExtension: "sh") else {
            launchFailed("Отсутствует встроенный скрипт. Соберите приложение заново.")
            return
        }
        let proc = Process()
        let stdin = Pipe()
        let output = Pipe()
        session = UUID().uuidString
        let currentSession = session
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = [backend.path, "--gui"]
        let original = ProcessInfo.processInfo.environment
        var env: [String: String] = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TERM": "dumb", "NO_COLOR": "1", "ISEC_UI_TOKEN": session]
        // Do not inherit shell startup files, DYLD overrides or arbitrary execution hooks.
        for key in ["HOME", "USER", "LOGNAME", "TMPDIR"] {
            if let value = original[key] { env[key] = value }
        }
        // Sidecar configuration is external to the signed application bundle.
        // The global managed configuration takes precedence in the backend.
        env["ISEC_WEBHOOK_FILE"] = Bundle.main.bundleURL.deletingLastPathComponent()
            .appendingPathComponent("ISEC-webhook.conf").path
        proc.environment = env
        proc.standardInput = stdin
        proc.standardOutput = output
        proc.standardError = output
        process = proc
        input = stdin
        running = true
        do {
            try proc.run()
            try? output.fileHandleForWriting.close()
        } catch {
            launchFailed(error.localizedDescription)
            return
        }
        // Drain output on a worker; send complete UTF-8 lines to the main queue.
        // Wait for EOF before publishing completion so final report events arrive first.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let handle = output.fileHandleForReading
            var buffer = Data()
            while true {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let newline = buffer.firstIndex(of: 10) {
                    let one = Data(buffer[..<newline])
                    buffer.removeSubrange(...newline)
                    let text = String(decoding: one, as: UTF8.self)
                    DispatchQueue.main.async { [weak self] in
                        guard let self, self.session == currentSession else { return }
                        self.consume(text)
                    }
                }
                // Prevent a broken external command from growing the buffer without bound.
                if buffer.count > 262_144 {
                    let text = String(decoding: buffer.prefix(4096), as: UTF8.self)
                    buffer.removeAll(keepingCapacity: true)
                    DispatchQueue.main.async { [weak self] in self?.appendLog(text + " …") }
                }
            }
            if !buffer.isEmpty {
                let text = String(decoding: buffer, as: UTF8.self)
                DispatchQueue.main.async { [weak self] in self?.consume(text) }
            }
            proc.waitUntilExit()
            let code = Int(proc.terminationStatus)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.session == currentSession else { return }
                self.complete(code)
            }
        }
    }

    func answer(_ yes: Bool) {
        guard running, let pending = question else { return }
        question = nil
        if demo { demoAnswer(pending, yes: yes); return }
        do {
            try input?.fileHandleForWriting.write(contentsOf: Data((yes ? "1\n" : "2\n").utf8))
        } catch {
            appendLog("Не удалось передать ответ: \(error.localizedDescription)")
            // Closing the pipe releases the backend's waiting read; never kill an installer.
            try? input?.fileHandleForWriting.close()
        }
    }

    func openLog() {
        guard !logPath.isEmpty else { return }
        let url = URL(fileURLWithPath: logPath).standardizedFileURL
        let base = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/ISEC").standardizedFileURL.path + "/"
        guard url.path.hasPrefix(base) else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    private func launchFailed(_ message: String) {
        startError = message
        running = false
        finished = true
        exitCode = 64
        process = nil
        input = nil
    }

    private func complete(_ code: Int) {
        running = false
        finished = true
        question = nil
        if exitCode == nil { exitCode = code }
        if detail.isEmpty { detail = code == 0 ? "commands_completed" : "interrupted" }
        if report == "pending" { report = "failed" }
        try? input?.fileHandleForWriting.close()
        input = nil
        process = nil
    }

    private func appendLog(_ line: String) {
        let cleaned = line.replacingOccurrences(of: "\r", with: "")
        guard !cleaned.isEmpty else { return }
        lines.append(String(cleaned.prefix(4096)))
        if lines.count > 400 { lines.removeFirst(lines.count - 400) }
    }

    private func consume(_ raw: String) {
        let line = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
        let fields = line.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
        guard fields.count == 4, fields[0] == "ISEC", fields[1] == Substring(session) else {
            appendLog(line); return
        }
        let key = String(fields[2]), value = String(fields[3])
        switch key {
        case "stage": if let n = Int(value), (1...5).contains(n) { stage = n; installing = "" }
        case "question": question = UpdateQuestion(rawValue: value)
        case "host": host = value
        case "user": user = value
        case "os_before": osBefore = value
        case "os_after": osAfter = value
        case "version": version = value
        case "target": target = value
        case "os_count": osCount = Int(value)
        case "app_count": appCount = Int(value)
        case "mode": mode = value
        case "candidate": if !candidates.contains(value) && candidates.count < 150 { candidates.append(value) }
        case "warning": if !warnings.contains(value) && warnings.count < 80 { warnings.append(value) }
        case "installing": installing = value
        case "authorization": authorization = value
        case "detail": detail = value
        case "os_status": osStatus = value
        case "app_status": appStatus = value
        case "errors": errors = Int(value) ?? 0
        case "manual": manual = Int(value) ?? 0
        case "report": report = value
        case "log_path": logPath = value
        case "exit_code": exitCode = Int(value)
        default: break
        }
    }

    // An isolated offline design preview. No subprocess, network or installation.
    private func startDemo() {
        running = true
        stage = 1
        question = .network
        host = "MAC-ISEC-DEMO"
        user = "demo.user"
        osBefore = "26.6.1"
        warnings = ["Демонстрационный режим: обновления и отправка отчётов отключены."]
    }
    private func demoAnswer(_ pending: UpdateQuestion, yes: Bool) {
        switch pending {
        case .network:
            if !yes { demoFinish("cancelled", code: 3); return }
            stage = 2
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { [weak self] in
                guard let self, self.running else { return }
                if self.demoClean {
                    self.osCount = 0; self.appCount = 0
                    self.demoFinish("no_updates_available", code: 0)
                } else {
                    self.osCount = 2; self.appCount = 2
                    self.candidates = ["macOS · 26.7.3", "macOS · 27.2", "Homebrew · Google Chrome", "Microsoft Office · Word"]
                    self.stage = 3; self.question = .mode
                }
            }
        case .mode:
            mode = yes ? "minor" : "full"
            target = yes ? "26.7.3" : "27.2"
            question = .confirm
        case .confirm:
            if !yes { demoFinish("cancelled", code: 2); return }
            stage = 4; installing = "Google Chrome"
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { [weak self] in
                guard let self, self.running else { return }
                self.stage = 5; self.installing = "macOS " + self.target
                self.authorization = "В рабочем режиме здесь может появиться системный запрос администратора."
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                guard let self, self.running else { return }
                self.osAfter = self.osBefore
                self.manual = 1
                self.demoFinish("manual_review_or_restart_required", code: 4)
            }
        }
    }
    private func demoFinish(_ value: String, code: Int) {
        detail = value; exitCode = code; report = "not_sent"
        running = false; finished = true; question = nil
        if osAfter.isEmpty { osAfter = osBefore }
    }
}

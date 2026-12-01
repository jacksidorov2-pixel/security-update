import SwiftUI
import AppKit

private let navy = Color(red: 0.045, green: 0.10, blue: 0.18)
private let teal = Color(red: 0.03, green: 0.65, blue: 0.59)
private let mutedTeal = Color(red: 0.35, green: 0.88, blue: 0.80)

@MainActor
struct Dashboard: View {
    @ObservedObject var model: UpdateModel
    @State private var showLog = false
    @Environment(\.colorScheme) private var colorScheme

    private let steps: [(String, String)] = [
        ("Корпоративная сеть", "network"),
        ("Поиск обновлений", "magnifyingglass"),
        ("Режим установки", "slider.horizontal.3"),
        ("Приложения", "square.stack.3d.up"),
        ("macOS", "laptopcomputer")
    ]

    var body: some View {
        HStack(spacing: 0) {
            sidebar
                .frame(width: 228)
            VStack(spacing: 0) {
                header
                Divider().opacity(0.55)
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        mainCard
                        if !model.warnings.isEmpty && (model.stage >= 2 || model.finished) { noticeCard }
                        if showLog { logCard }
                    }
                    .padding(28)
                }
                Divider().opacity(0.55)
                footer
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
        .tint(teal)
        .background(CloseButtonGuard(running: model.running))
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 22) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 13)
                        .fill(LinearGradient(colors: [teal, Color(red: 0.03, green: 0.39, blue: 0.58)], startPoint: .topLeading, endPoint: .bottomTrailing))
                        .frame(width: 48, height: 48)
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 26, weight: .semibold))
                        .foregroundStyle(.white)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("ISEC")
                        .font(.system(size: 24, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                    Text("SECURITY CENTER")
                        .font(.system(size: 8, weight: .semibold))
                        .tracking(1.7)
                        .foregroundStyle(mutedTeal)
                }
            }
            .padding(.top, 4)
            VStack(alignment: .leading, spacing: 6) {
                Text("БЕЗОПАСНОСТЬ")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(1.2)
                    .foregroundStyle(Color.white.opacity(0.43))
                    .padding(.bottom, 8)
                ForEach(Array(steps.enumerated()), id: \.offset) { index, item in
                    stepRow(index + 1, title: item.0, symbol: item.1)
                }
            }
            Spacer(minLength: 8)
            VStack(alignment: .leading, spacing: 7) {
                Label(model.demo ? "ДЕМОРЕЖИМ" : "КОРПОРАТИВНЫЙ РЕЖИМ", systemImage: model.demo ? "eye" : "lock.shield")
                    .font(.system(size: 9, weight: .semibold))
                    .tracking(0.5)
                    .foregroundStyle(mutedTeal)
                Text(model.demo ? "Без установки и отправки данных" : "Обновляйте устройство своевременно")
                    .font(.system(size: 11))
                    .foregroundStyle(Color.white.opacity(0.58))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(13)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
            Text("Версия GUI 0.1.0")
                .font(.caption2)
                .foregroundStyle(Color.white.opacity(0.38))
        }
        .padding(20)
        .background(navy)
    }

    private func stepRow(_ number: Int, title: String, symbol: String) -> some View {
        let active = !model.finished && model.stage == number
        // Completed steps are only marked when the backend actually advanced past them.
        let completed = model.stage > number
        return HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill(active ? teal : completed ? mutedTeal.opacity(0.15) : Color.white.opacity(0.07))
                    .frame(width: 29, height: 29)
                Image(systemName: completed ? "checkmark" : symbol)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(active ? .white : completed ? mutedTeal : .white.opacity(0.46))
            }
            Text(title)
                .font(.system(size: 12, weight: active ? .semibold : .regular))
                .foregroundStyle(active ? .white : Color.white.opacity(completed ? 0.77 : 0.48))
            Spacer(minLength: 0)
        }
        .padding(.vertical, 9)
        .padding(.horizontal, 8)
        .background(active ? Color.white.opacity(0.105) : .clear, in: RoundedRectangle(cornerRadius: 9))
    }

    private var header: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Центр обновлений")
                    .font(.system(size: 24, weight: .bold))
                Text("Управление безопасностью рабочего устройства")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            HStack(spacing: 9) {
                Image(systemName: "laptopcomputer")
                    .font(.system(size: 20, weight: .medium))
                    .foregroundStyle(teal)
                VStack(alignment: .leading, spacing: 3) {
                    Text(model.host).font(.system(size: 12, weight: .semibold)).lineLimit(1)
                    Text("macOS " + model.osBefore)
                        .font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            .padding(11)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.primary.opacity(0.08)))
            .frame(maxWidth: 225)
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 20)
    }

    @ViewBuilder private var mainCard: some View {
        if model.finished {
            resultCard
        } else if let question = model.question {
            switch question {
            case .network: networkCard
            case .mode: modeCard
            case .confirm: confirmCard
            }
        } else {
            scanningCard
        }
    }

    private func symbolBadge(_ symbol: String, color: Color = teal) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 28, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: 62, height: 62)
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 17))
    }

    private func card<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 18, content: content)
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 18))
            .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(Color.primary.opacity(0.07)))
            .shadow(color: .black.opacity(colorScheme == .dark ? 0.16 : 0.035), radius: 11, x: 0, y: 5)
    }

    private func heading(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.system(size: 23, weight: .bold)).fixedSize(horizontal: false, vertical: true)
            Text(subtitle).font(.system(size: 13)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private var networkCard: some View {
        card {
            symbolBadge("network")
            heading("Подключитесь к корпоративной сети",
                    "Перед проверкой и установкой обновлений необходимо подключиться к корпоративному VPN или находиться в офисной сети.")
            HStack(spacing: 12) {
                smallInfo("VPN", detail: "Удалённая работа", symbol: "lock.shield")
                smallInfo("Офисная сеть", detail: "Работа из офиса", symbol: "building.2")
            }
            Label("Сохраните открытые документы и подключите компьютер к питанию.", systemImage: "info.circle")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Не подключён") { model.answer(false) }
                    .buttonStyle(.bordered)
                Spacer()
                Button { model.answer(true) } label: {
                    Label("Я подключён", systemImage: "arrow.right")
                        .padding(.horizontal, 6)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
        }
    }

    private func smallInfo(_ title: String, detail: String, symbol: String) -> some View {
        HStack(spacing: 9) {
            Image(systemName: symbol).font(.system(size: 21)).foregroundStyle(teal)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Text(detail).font(.system(size: 11)).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11))
    }

    private var modeCard: some View {
        card {
            symbolBadge("slider.horizontal.3")
            heading("Нужно сохранить текущую версию macOS?",
                    "Выберите режим с учётом требований разработки и тестирования приложений.")
            metrics
            modeButton("Сохранить текущую ветку", subtitle: "Только minor-обновления и патчи. Новая major-версия не устанавливается.", badge: "Для разработки", symbol: "chevron.left.forwardslash.chevron.right", answer: true)
            modeButton("Разрешить полное обновление", subtitle: "Последняя совместимая версия macOS, предложенная системой.", badge: "Рекомендуется", symbol: "arrow.up.circle", answer: false)
        }
    }

    private func modeButton(_ title: String, subtitle: String, badge: String, symbol: String, answer: Bool) -> some View {
        Button { model.answer(answer) } label: {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .font(.system(size: 25, weight: .medium))
                    .foregroundStyle(teal)
                    .frame(width: 38)
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text(title).font(.system(size: 13, weight: .semibold))
                        Text(badge)
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(teal)
                            .padding(.horizontal, 7).padding(.vertical, 4)
                            .background(teal.opacity(0.11), in: Capsule())
                    }
                    Text(subtitle).font(.system(size: 11)).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 4)
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }
            .padding(13)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11))
            .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(teal.opacity(0.25)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
    }

    private var metrics: some View {
        HStack(spacing: 12) {
            metric("Apple", value: model.osCount.map(String.init) ?? "—", symbol: "apple.logo")
            metric("Приложения", value: model.appCount.map(String.init) ?? "—", symbol: "square.grid.2x2")
        }
    }

    private func metric(_ label: String, value: String, symbol: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(label, systemImage: symbol).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
            Text(value).font(.system(size: 26, weight: .bold, design: .rounded))
                .monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(13)
        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11))
    }

    private var candidateList: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("Обнаруженные позиции")
                .font(.system(size: 12, weight: .semibold))
            Text("Установлены будут только разрешённые обновления выбранного режима.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            ForEach(Array(model.candidates.prefix(12)), id: \.self) { item in
                HStack(spacing: 8) {
                    Image(systemName: "arrow.down.circle")
                        .foregroundStyle(teal)
                    Text(item).font(.system(size: 12)).textSelection(.enabled)
                    Spacer()
                }
                .padding(.vertical, 3)
            }
            if model.candidates.count > 12 {
                Text("И ещё \(model.candidates.count - 12) позиций — см. журнал.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 11))
    }

    private var confirmCard: some View {
        card {
            symbolBadge("arrow.down.circle")
            heading("Готово к установке", "Проверьте найденные обновления и подтвердите запуск. В процессе может понадобиться системный запрос администратора.")
            metrics
            HStack {
                Text("Режим").foregroundStyle(.secondary)
                Spacer()
                Text(model.modeTitle).fontWeight(.semibold)
            }.font(.system(size: 12))
            if !model.target.isEmpty {
                HStack {
                    Text("Целевая macOS").foregroundStyle(.secondary)
                    Spacer()
                    Text(model.osBefore + " → " + model.target).fontWeight(.semibold)
                }.font(.system(size: 12))
            }
            if !model.candidates.isEmpty { candidateList }
            HStack {
                Button("Отмена") { model.answer(false) }.buttonStyle(.bordered)
                Spacer()
                Button { model.answer(true) } label: {
                    Label("Установить обновления", systemImage: "arrow.down.to.line")
                        .padding(.horizontal, 5)
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
            }
        }
    }

    private var scanningCard: some View {
        card {
            HStack(spacing: 14) {
                symbolBadge(model.stage >= 4 ? "arrow.down.circle" : "magnifyingglass")
                VStack(alignment: .leading, spacing: 6) {
                    Text(model.report == "pending" ? "Отправляем результат" : model.stage >= 4 ? "Установка обновлений" : "Проверяем устройство")
                        .font(.system(size: 22, weight: .bold))
                    Text(model.installing.isEmpty ? "Пожалуйста, дождитесь результата." : model.installing)
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
            }
            // An indeterminate progress bar is honest: Apple/vendor tools don't expose reliable percentages.
            ProgressView().progressViewStyle(.linear).tint(teal)
            Text(model.stage >= 4 ? "Не закрывайте приложение и не отключайте сеть." : "Проверяются доступные источники обновлений.")
                .font(.system(size: 12)).foregroundStyle(.secondary)
            metrics
            if !model.candidates.isEmpty { candidateList }
            if !model.authorization.isEmpty {
                Label(model.authorization, systemImage: "lock.shield")
                    .font(.system(size: 12)).foregroundStyle(.secondary)
            }
        }
    }

    private var resultColor: Color {
        switch model.exitCode ?? -1 {
        case 0: return teal
        case 4: return .orange
        case 2, 3: return .secondary
        default: return .red
        }
    }

    private var resultCard: some View {
        card {
            symbolBadge(model.exitCode == 0 ? "checkmark.circle.fill" : model.exitCode == 4 ? "exclamationmark.triangle.fill" : model.exitCode == 2 || model.exitCode == 3 ? "xmark.circle" : "exclamationmark.circle.fill", color: resultColor)
            heading(model.outcomeTitle, model.outcomeBody)
            metrics
            VStack(alignment: .leading, spacing: 8) {
                resultRow("Версия macOS", model.osAfter.isEmpty ? model.osBefore : model.osAfter)
                if !model.target.isEmpty { resultRow("Целевая версия", model.target) }
                resultRow("Режим", model.modeTitle)
                resultRow("Ошибки", String(model.errors))
                if model.manual > 0 { resultRow("Ручная проверка / завершение", String(model.manual)) }
            }
            .padding(13)
            .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11))
            HStack(spacing: 9) {
                Image(systemName: model.report == "sent" ? "checkmark.seal.fill" : model.report == "failed" ? "exclamationmark.circle.fill" : "info.circle")
                    .foregroundStyle(model.report == "sent" ? teal : model.report == "failed" ? .orange : .secondary)
                Text(model.reportTitle).font(.system(size: 12, weight: .semibold))
                Spacer()
            }
            .padding(13)
            .background((model.report == "failed" ? Color.orange : teal).opacity(0.09), in: RoundedRectangle(cornerRadius: 11))
            HStack {
                if !model.logPath.isEmpty { Button("Показать журнал в Finder") { model.openLog() }.buttonStyle(.bordered) }
                Spacer()
                Button("Закрыть") { NSApplication.shared.terminate(nil) }
                    .buttonStyle(.borderedProminent).controlSize(.large)
            }
        }
    }

    private func resultRow(_ title: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).foregroundStyle(.secondary)
            Spacer()
            Text(value).fontWeight(.medium).textSelection(.enabled)
        }
        .font(.system(size: 12))
    }

    private var noticeCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            Label("Рекомендации и ограничения", systemImage: "info.circle.fill")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.orange)
            ForEach(Array(model.warnings.prefix(12)), id: \.self) { message in
                Text("• " + message)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if model.warnings.count > 12 {
                Text("Остальные сообщения доступны в журнале.").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding(15)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.075), in: RoundedRectangle(cornerRadius: 12))
    }

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            Label("Технический журнал", systemImage: "doc.text.magnifyingglass")
                .font(.system(size: 12, weight: .semibold))
            ScrollView {
                Text(model.lines.isEmpty ? "Пока нет записей." : model.lines.joined(separator: "\n"))
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 200)
        }
        .padding(15)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }

    private var footer: some View {
        HStack {
            Label(model.demo ? "Демо • без отправки данных" : "Результат попытки передаётся в ИБ", systemImage: model.demo ? "eye" : "lock.shield")
                .font(.system(size: 11)).foregroundStyle(.secondary)
            Spacer()
            Button { showLog.toggle() } label: {
                Label(showLog ? "Скрыть журнал" : "Журнал", systemImage: "doc.text")
            }
            .buttonStyle(.borderless)
            .font(.system(size: 11, weight: .medium))
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 13)
    }
}

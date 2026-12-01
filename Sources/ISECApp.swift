import SwiftUI
import AppKit
import Darwin

@MainActor
final class ISECAppDelegate: NSObject, NSApplicationDelegate {
    weak var model: UpdateModel?
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model?.running == true else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = "Проверка или обновление ещё выполняется"
        alert.informativeText = "Дождитесь результата. Если на экране есть вопрос, отмените действие соответствующей кнопкой."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Продолжить работу")
        alert.runModal()
        return .terminateCancel
    }
}

@main
@MainActor
struct ISECApp: App {
    @NSApplicationDelegateAdaptor(ISECAppDelegate.self) private var delegate
    @StateObject private var model = UpdateModel()
    var body: some Scene {
        Window("ISEC Security Update Center", id: "main") {
            Dashboard(model: model)
                .frame(minWidth: 850, minHeight: 610)
                .onAppear {
                    delegate.model = model
                    model.start()
                }
        }
        .defaultSize(width: 940, height: 680)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

// Prevent accidental window close during a running workflow.
// The macOS termination delegate still handles Cmd-Q.
struct CloseButtonGuard: NSViewRepresentable {
    let running: Bool
    func makeNSView(context: Context) -> NSView { NSView() }
    func updateNSView(_ view: NSView, context: Context) {
        DispatchQueue.main.async {
            view.window?.standardWindowButton(.closeButton)?.isEnabled = !running
        }
    }
}

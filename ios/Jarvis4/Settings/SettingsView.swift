// Settings (Jarvis Key vault): Stores, Repos, Encrypted backup, Kernel setup & health, and quick links to Jarvis Chat.
import SwiftUI

enum SettingsRoute: Hashable { case stores, repos, addRepo, backup, kernel }

struct SettingsView: View {
  @Environment(AppModel.self) private var model
  @State private var path: [SettingsRoute] = []

  var body: some View {
    NavigationStack(path: $path) {
      List {
        Section {
          NavigationLink(value: SettingsRoute.stores) {
            LabeledContent { Text(model.stores.loaded ? "\(model.stores.items.count)" : "") } label: { Label("Stores", systemImage: "shippingbox") }
          }
          .accessibilityElement(children: .combine).accessibilityIdentifier("open-stores")
          NavigationLink(value: SettingsRoute.repos) {
            LabeledContent { Text("\(model.repos.count)") } label: { Label("Repos", systemImage: "chevron.left.forwardslash.chevron.right") }
          }
          .accessibilityElement(children: .combine).accessibilityIdentifier("open-repos")
          NavigationLink(value: SettingsRoute.backup) { Label("Encrypted backup", systemImage: "arrow.down.doc") }
            .accessibilityIdentifier("open-backup")
        } header: { Text("Vault") }

        Section {
          if let k = model.kernelHealth {
            LabeledContent("Kernel", value: !k.checked ? "Checking…" : k.healthy ? "Healthy" : k.problems.first ?? "Not healthy")
              .accessibilityElement(children: .combine).accessibilityIdentifier("settings-kernel-health")
          }
          NavigationLink(value: SettingsRoute.kernel) { Label("Kernel", systemImage: "cpu") }
            .accessibilityIdentifier("open-kernel")
        } header: { Text("Jarvis Key") } footer: {
          Text("Jarvis Key holds this iPhone's Secure Enclave keys for approvals, secret stores, deploy keys and the kernel roster.")
        }

        Section {
          Link(destination: URL(string: "https://chat.deyaochen.com/")!) {
            Label("Open Jarvis Chat", systemImage: "bubble.left.and.bubble.right")
          }
          .accessibilityIdentifier("settings-open-chat")
          Link(destination: URL(string: "https://chat.deyaochen.com/ops/")!) {
            Label("Open Ops Dashboard", systemImage: "gauge.with.dots.needle.33percent")
          }
          .accessibilityIdentifier("settings-open-ops")
        } header: { Text("Web") }
      }
      .navigationTitle("Settings")
      .refreshable { await model.refresh(); await model.loadStores() }
      .navigationDestination(for: SettingsRoute.self) { r in
        switch r {
        case .stores: StoresView()
        case .repos: ReposView(path: $path)
        case .addRepo: AddRepoView(path: $path)
        case .backup: BackupView()
        case .kernel: KernelSetupView()
        }
      }
    }
  }
}

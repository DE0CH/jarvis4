// Jarvis Key tabs: Inbox (Face ID review queue) and Settings (Vault: Stores, Repos, Backup, Kernel).
import SwiftUI

struct MainTabs: View {
  @Environment(AppModel.self) private var model

  var body: some View {
    @Bindable var model = model
    TabView(selection: $model.tab) {
      Tab("Inbox", systemImage: "tray", value: AppTab.inbox) { InboxView() }
        .badge(model.inboxCount)
      Tab("Settings", systemImage: "gear", value: AppTab.settings) { SettingsView() }
    }
    .tabViewStyle(.sidebarAdaptable)
    .onChange(of: model.tab) { _, t in
      if t == .settings {
        Task { await model.loadStores() }
      }
    }
  }
}

// Inbox and clipboard actions for Jarvis Key.
import Foundation
import UIKit

extension AppModel {
  func copy(_ text: String, _ what: String) {
    UIPasteboard.general.string = text
    say("Copied")
  }

  // ---- the Inbox ----
  func deny(_ it: InboxItem) async {
    await pendUntil("q:" + it.id, "Denying…", 30, action: { try await RouterClient.shared.inboxDeny(it.id) },
                    until: { m in !m.inbox.contains { $0.id == it.id } })
  }

  func denyBatch(_ b: InboxBatch) async {
    await pendUntil("b:" + b.id, "Denying…", 30, action: { try await RouterClient.shared.inboxDenyBatch(b.id) },
                    until: { m in !m.inboxBatches.contains { $0.id == b.id } })
  }
}

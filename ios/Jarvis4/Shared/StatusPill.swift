// A small coloured capsule for a state ("Sensitive", "Unlocked", "Batch"), as Apple's apps tag rows.
import SwiftUI

struct StatusPill: View {
  let text: String
  var color: Color = .secondary
  var spinning = false
  var body: some View {
    HStack(spacing: 4) {
      if spinning { ProgressView().controlSize(.mini) }
      Text(text).font(.caption.weight(.medium)).lineLimit(1)
    }
    .padding(.horizontal, 8).padding(.vertical, 3)
    .foregroundStyle(color)
    .background(color.opacity(0.14), in: .capsule)
    .accessibilityElement(children: .combine)
  }
}

// Settings: Gemini usage (Google AI Ultra / Antigravity quota), Stores, Repos and Machines, the Fly spend against the
// cap, and Jarvis 4 itself with Reset or recover and the encrypted backup (an offline copy of the stores).
import SwiftUI

enum SettingsRoute: Hashable { case stores, repos, addRepo, machines, backup, content, pairedApps, kernel }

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
          NavigationLink(value: SettingsRoute.content) { Label("Content", systemImage: "folder") }
            .accessibilityIdentifier("open-content")
          NavigationLink(value: SettingsRoute.machines) { Label("Machines", systemImage: "server.rack") }
            .accessibilityIdentifier("open-machines")
          NavigationLink(value: SettingsRoute.pairedApps) { Label("Paired apps", systemImage: "iphone.and.arrow.forward") }
            .accessibilityIdentifier("open-paired-apps")
        }
        GeminiUsageSection()
        SpendSection()
        Section {
          if let k = model.kernelHealth {
            LabeledContent("Kernel", value: !k.checked ? "Checking…" : k.healthy ? "Healthy" : k.problems.first ?? "Not healthy")
              .accessibilityElement(children: .combine).accessibilityIdentifier("settings-kernel-health")
          } else {
            LabeledContent("Core", value: model.coreUp ? "Running" : "Not answering")
          }
          if !model.noCore { // with no core, the kernel's secrets is Recovered under Kernel
            Button("Reset or recover…", systemImage: "key.horizontal") { model.showSetup = true }.accessibilityIdentifier("open-setup")
          }
          NavigationLink(value: SettingsRoute.backup) { Label("Encrypted backup", systemImage: "arrow.down.doc") }
            .accessibilityIdentifier("open-backup")
          NavigationLink(value: SettingsRoute.kernel) { Label("Kernel", systemImage: "cpu") }
            .accessibilityIdentifier("open-kernel")
        } header: { Text("Jarvis 4") } footer: {
          Text(model.noCore ? "Jarvis 4 runs the kernel only: Recover its secrets under Kernel." : "Either pairs this iPhone again.")
        }
        if model.coreNext != .null { NextCoreSection() }
      }
      .navigationTitle("Settings")
      .refreshable { await model.refresh(); await model.loadStores() }
      .navigationDestination(for: SettingsRoute.self) { r in
        switch r {
        case .stores: StoresView()
        case .repos: ReposView(path: $path)
        case .addRepo: AddRepoView(path: $path)
        case .machines: MachinesView()
        case .backup: BackupView()
        case .content: ContentStoresView()
        case .pairedApps: PairedAppsView()
        case .kernel: KernelSetupView()
        }
      }
    }
  }
}

/// the next core (blue/green, rust/router/src/nextcore.rs): a core release runs next to the serving core; it is Recovered alongside
/// with the same kit (a standby) and serves once the router flips to it
private struct NextCoreSection: View {
  @Environment(AppModel.self) private var model
  private var serving: String { model.coreNext["up"].bool == true ? (model.coreNext["serving"].text ?? "empty") : "down" }
  private var label: String {
    switch serving {
    case "empty": "Empty"
    case "standby": "Standby"
    case "serving": "Serving"
    case "handed-off": "Handed off"
    case "down": "Not answering"
    default: serving
    }
  }
  var body: some View {
    Section {
      LabeledContent("Next core") { StatusPill(text: label, color: serving == "standby" || serving == "serving" ? .green : serving == "empty" ? .orange : .secondary) }
        .accessibilityElement(children: .combine).accessibilityIdentifier("next-core-\(serving)")
      if serving == "empty" {
        Button("Recover alongside…", systemImage: "arrow.left.arrow.right") { model.showNextSetup = true }.accessibilityIdentifier("open-next-setup")
      }
    } header: { Text("Next core") } footer: {
      if serving == "standby" { Text("Waiting for the running core to hand over.") }
    }
  }
}

/// an amount in its own currency, the app's house style for money (`GBP 31.50`)
private func creditsMoney(_ amount: Double, _ currency: String) -> String {
  "\(currency) " + String(format: "%.2f", amount)
}

/// Google AI Ultra / Antigravity Gemini quota (GET api/gemini/usage, rust/router/src/geminiusage.rs)
private struct GeminiUsageSection: View {
  @State private var u: JSON?
  @State private var error: String?
  @State private var busy = false

  var body: some View {
    Section {
      if let u {
        if u["connected"].bool != true {
          Text("No Gemini login synced yet. Start an Aviary or Antigravity session to sync automatically.")
            .font(.footnote)
            .foregroundStyle(.secondary)
            .accessibilityIdentifier("gemini-usage-disconnected")
        } else {
          if let email = u["email"].text { LabeledContent("Account", value: email) }
          if let tier = u["tier"].text { LabeledContent("Plan", value: tier) }
          let windows = u["windows"].array
          if windows.isEmpty {
            Text("No quota windows reported").foregroundStyle(.secondary)
          }
          ForEach(Array(windows.enumerated()), id: \.offset) { _, w in
            let usedPct = max(0.0, min(100.0, w["usedPercent"].double ?? Double(w["percent"].int ?? 0)))
            let color: Color = usedPct >= 90 ? .red : usedPct >= 75 ? .orange : .green
            VStack(alignment: .leading, spacing: 4) {
              LabeledContent(w["label"].text ?? "Gemini") {
                Text("\(usedPct.formatted(.number.precision(.fractionLength(1))))% used")
                  .bold()
                  .foregroundStyle(color)
              }
              ProgressView(value: usedPct, total: 100).tint(color)
              if let r = w["resetsAt"].string?.isoDate {
                LabeledContent("Resets", value: Fmt.fromNow(r)).font(.footnote).foregroundStyle(.secondary)
              }
            }
          }
          let c = u["credits"]
          if c.object != nil {
            if c["connected"].bool == true {
              let currency = c["currency"].text ?? "USD"
              LabeledContent("API credits", value: creditsMoney(c["usable"].double ?? 0, currency))
                .accessibilityIdentifier("gemini-credits-usable")
              if c["stale"].bool == true { StatusPill(text: "Last good reading", color: .orange) }
              ForEach(Array((c["grants"].array ?? []).enumerated()), id: \.offset) { _, g in
                let gc = g["currency"].text ?? currency
                let state = g["state"].text ?? "available"
                LabeledContent(g["displayName"].text ?? g["id"].text ?? "Credit",
                               value: "\(creditsMoney(g["remaining"].double ?? 0, gc)) of \(creditsMoney(g["original"].double ?? 0, gc))")
                  .font(.footnote)
                  .foregroundStyle(state == "available" ? .primary : .secondary)
              }
              if let e = c["error"].text { ErrorRow(text: e) }
            } else {
              Text("API credits are not connected yet. Push the Google web session from a session signed in to AI Studio.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
          }
          if let at = u["fetchedAt"].string?.isoDate {
            LabeledContent("Fetched", value: Fmt.fromNow(at)).font(.footnote).foregroundStyle(.secondary)
          }
          if u["stale"].bool == true {
            StatusPill(text: "Last good reading", color: .orange)
            if let e = u["error"].string { ErrorRow(text: e) }
          }
        }
      } else if let error {
        ErrorRow(text: error)
      } else {
        ProgressView()
      }
      Button(busy ? "Refreshing…" : "Refresh", systemImage: "arrow.clockwise") { Task { await load(force: true) } }
        .disabled(busy)
        .accessibilityIdentifier("usage-refresh-gemini")
    } header: {
      Text("Gemini usage")
    }
    .task { await load(force: false) }
  }

  private func load(force: Bool) async {
    busy = force
    defer { busy = false }
    do {
      u = try await RouterClient.shared.get("api/gemini/usage" + (force ? "?refresh=1" : ""))
      error = nil
    } catch {
      self.error = errText(error)
    }
  }
}

/// the spend against the cap (AWS + fabric, one pool: the router's estimate from what runs, and Cost Explorer's figure)
private struct SpendSection: View {
  @Environment(AppModel.self) private var model
  var body: some View {
    let b = model.budget
    Section {
      if b.isNull {
        Text("No reading yet").foregroundStyle(.secondary)
      } else {
        let cap = b["capUsd"].double ?? 0, spent = b["spentUsd"].double ?? 0
        let pct = cap > 0 ? min(100, Int((spent / cap * 100).rounded())) : 0
        let color: Color = b["capped"].bool == true ? .red : b["warned"].bool == true ? .orange : .green
        LabeledContent(b["month"].string ?? "Month") { Text(Double(pct) / 100, format: .percent).bold().foregroundStyle(color) }
        ProgressView(value: Double(pct), total: 100).tint(color)
        LabeledContent("Spent", value: Fmt.usd(spent)).accessibilityIdentifier("budget-spent")
        LabeledContent("Cap · sessions pause", value: Fmt.usd(cap))
        LabeledContent("DM at", value: Fmt.usd(b["warnUsd"].double ?? 0))
        LabeledContent("Rate now", value: Fmt.usd(b["ratePerHour"].double ?? 0) + "/h")
        LabeledContent("A month at this rate", value: Fmt.usd(b["perMonth"].double ?? 0))
        LabeledContent("Running machines", value: "\(b["running"].int ?? 0)")
        let aws = b["aws"]
        if aws.isNull {
          LabeledContent("AWS", value: "Not counted")
        } else {
          LabeledContent("AWS", value: Fmt.usd(aws["spentUsd"].double ?? 0)).accessibilityIdentifier("budget-aws")
          LabeledContent("AWS estimate", value: Fmt.usd(aws["estimateUsd"].double ?? 0))
          LabeledContent("AWS billed", value: Fmt.usd(aws["billedUsd"].double ?? 0))
          if !aws["fabric"].isNull {
            // the fabric's part of the AWS estimate (rust/router/src/awsbudget.rs)
            LabeledContent("Of which the fabric", value: Fmt.usd(aws["fabric"]["estimateUsd"].double ?? 0))
          }
          LabeledContent("AWS running", value: "\(aws["running"].int ?? 0)")
          if let e = aws["error"].text { ErrorRow(text: "AWS: \(e)") }
        }
      }
    } header: { Text("Spend · AWS") } footer: {
      Text("An estimate from published prices, not the invoices.")
    }
  }
}

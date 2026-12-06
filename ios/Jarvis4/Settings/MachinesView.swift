// Machines: AWS EC2 session instances (api/machines, rust/router/src/machines.rs) and Hetzner runners
// (project "runners", rust/router/src/runners.rs), each with the session it belongs to or none. Whatever stands out is
// flagged in amber. Destroy only for an AWS instance that belongs to no session; the router re-checks and destroys it
// through the kernel spawner.
import SwiftUI

struct MachinesView: View {
  @Environment(AppModel.self) private var model

  var body: some View {
    let doc = model.machinesDoc
    List {
      if let e = model.machines.error { ErrorRow(text: e) }
      if model.machines.loaded {
        Section {
          let n = doc["attention"].int ?? 0
          if n > 0 {
            LabeledContent { Text(n, format: .number) } label: { Label("Stand out", systemImage: "exclamationmark.triangle.fill") }
              .foregroundStyle(.orange)
              .accessibilityElement(children: .combine).accessibilityIdentifier("machines-attention")
          } else {
            Label("Nothing stands out", systemImage: "checkmark.circle").foregroundStyle(.green)
              .accessibilityElement(children: .combine).accessibilityIdentifier("machines-attention")
          }
          let own = model.machines.items
          LabeledContent("AWS instances", value: "\(own.count)")
          LabeledContent("With no session", value: "\(own.count { $0.sessionId == nil })")
          if let e = doc["configError"].text { ErrorRow(text: e) }
        } footer: {
          Text("A paused session has no machine.")
        }
        Section {
          if model.machines.items.isEmpty { Text("No AWS instances").foregroundStyle(.secondary) }
          ForEach(model.machines.items) { m in MachineRow(m: m) }
        } header: {
          Text("AWS EC2")
        }
        if doc["runners"]["project"].string != nil { RunnersSection(doc: doc["runners"]) }
      }
    }
    .overlay { if !model.machines.loaded && model.machines.error == nil { ProgressView("Loading…") } }
    .navigationTitle("Machines")
    .refreshable { await model.loadMachines() }
    .task { while !Task.isCancelled { await model.loadMachines(); try? await Task.sleep(for: .seconds(15)) } }
  }
}

/// the Hetzner runners: one row each, with its session
private struct RunnersSection: View {
  let doc: JSON
  var body: some View {
    let runners = doc["runners"].array
    Section {
      if let e = doc["error"].text { ErrorRow(text: e) }
      ForEach(Array(runners.enumerated()), id: \.offset) { _, r in RunnerRow(r: r) }
      if runners.isEmpty && doc["error"].text == nil { Text("No runners").foregroundStyle(.secondary) }
    } header: {
      HStack {
        Text("Hetzner")
        Text(doc["project"].string ?? "").monospaced()
      }
    } footer: {
      Text("A runner goes with its session: on Destroy, and on a pause with no wakeup or cron armed.")
    }
    .accessibilityIdentifier("runners")
  }
}

private struct RunnerRow: View {
  @Environment(AppModel.self) private var model
  let r: JSON
  private var id: String { r["id"].int.map(String.init) ?? "" }
  private var name: String { r["name"].string ?? id }
  private var canDelete: Bool { r["deletable"].bool == true }

  var body: some View {
    let status = r["status"].string ?? "unknown"
    VStack(alignment: .leading, spacing: 3) {
      HStack {
        Label(name, systemImage: "server.rack").font(.headline)
        Spacer()
        if let p = model.pending["runner:" + id] { StatusPill(text: p, color: .orange, spinning: true) }
        else { StatusPill(text: status, color: status == "running" ? .green : status == "off" ? .secondary : .orange) }
      }
      if let sid = r["sessionId"].text {
        LabeledContent("Session", value: model.session(sid)?.title ?? sid).font(.subheadline)
          .accessibilityElement(children: .combine).accessibilityIdentifier("runner-session-\(id)")
      } else {
        Text("No session").font(.subheadline.weight(.medium)).foregroundStyle(.orange)
      }
      if let a = r["attention"].text { Label(a, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange) }
      Text([r["type"].text, r["guest"].text, r["location"].text, r["monthly"].text].compactMap { $0 }.joined(separator: " · "))
        .font(.footnote).foregroundStyle(.secondary)
      if let c = r["created"].string?.isoDate { LabeledContent("Created", value: Fmt.ago(c)).font(.footnote) }
      if let ip = r["ipv6"].text { Text(ip).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled) }
    }
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("runner-\(id)")
    .swipeActions {
      if canDelete { Button("Delete", systemImage: "trash", role: .destructive) { Task { await delete() } } }
    }
    .contextMenu {
      if canDelete { Button("Delete", systemImage: "trash", role: .destructive) { Task { await delete() } } }
    }
  }
  private func delete() async {
    await model.exclusive("runner:" + id) {
      guard await model.confirm("Delete runner \(name)?", "The server and its disk go; nothing is kept.", action: "Delete runner", destructive: true) else { return }
      model.pend("runner:" + id, "Deleting…")
      defer { model.pend("runner:" + id, nil) }
      do {
        try await RouterClient.shared.call("POST", "api/runners/\(id)/delete")
        await model.loadMachines()
      } catch { model.fail(error, "Could not delete: ") }
    }
  }
}

private struct MachineRow: View {
  @Environment(AppModel.self) private var model
  let m: Machine
  private var canDestroy: Bool { m.sessionId == nil && m.noDestroy == nil }

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      HStack {
        Text(m.id).font(.headline.monospaced())
        Spacer()
        if let p = model.pending["machine:" + m.id] { StatusPill(text: p, color: .orange, spinning: true) }
        else { StatusPill(text: m.state.isEmpty ? "unknown" : m.state, color: m.state == "started" ? .green : ["starting", "created", "replacing"].contains(m.state) ? .orange : m.state == "failed" ? .red : .secondary) }
      }
      if let sid = m.sessionId {
        LabeledContent(m.current ? "Session" : "Earlier machine of", value: model.session(sid)?.title ?? sid).font(.subheadline)
          .accessibilityElement(children: .combine).accessibilityIdentifier("machine-session-\(m.id)")
      } else {
        Text("No session").font(.subheadline.weight(.medium)).foregroundStyle(.orange).accessibilityIdentifier("machine-orphan-\(m.id)")
      }
      if let a = m.attention { Label(a, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange) }
      Text([Fmt.region[m.region].map { "\($0) (\(m.region))" } ?? m.region, m.size, m.guest].filter { !$0.isEmpty }.joined(separator: " · "))
        .font(.footnote).foregroundStyle(.secondary)
      LabeledContent("Created", value: m.created.map(Fmt.ago) ?? "Unknown").font(.footnote)
      if m.sessionId == nil, let why = m.noDestroy { LabeledContent("No Destroy", value: why).font(.footnote).foregroundStyle(.secondary) }
    }
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("machine-\(m.id)")
    .swipeActions {
      if canDestroy { Button("Destroy", systemImage: "trash", role: .destructive) { Task { await destroy() } } }
    }
    .contextMenu {
      if canDestroy { Button("Destroy", systemImage: "trash", role: .destructive) { Task { await destroy() } } }
    }
  }
  private func destroy() async {
    await model.exclusive("machine:" + m.id) {
      guard await model.confirm("Destroy instance \(m.id)?", "Its disk goes too; nothing is archived.", action: "Destroy instance", destructive: true) else { return }
      model.pend("machine:" + m.id, "Destroying…")
      defer { model.pend("machine:" + m.id, nil) }
      do {
        try await RouterClient.shared.call("POST", "api/machines/\(m.id)/destroy")
        for _ in 0..<20 { await model.loadMachines(); if !model.machines.items.contains(where: { $0.id == m.id }) { break }; try? await Task.sleep(for: .seconds(1.5)) }
      } catch { model.fail(error, "Could not destroy: ") }
    }
  }
}

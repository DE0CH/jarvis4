import CryptoKit
import XCTest

/// Walks Jarvis Key on a simulator against the REAL kernel `secrets` + `ios-ci kernel-bridge` and router (`NO_CORE=1`)
/// running on the CI runner, with backups on a local S3 stand-in. ios.yml runs it once per appearance (light, then dark):
/// Kernel setup & Recover (with the public TEST kit) → Stores (list, create, unlock/lock, key list, about text) →
/// Encrypted backup (download, signature checks, share sheet) → Inbox session approval with signed image (foreground/
/// background stability + hash check + Reject) → Repos (add deploy key, sensitive repo check, remove) →
/// Inbox batch (deny all, allow all under one Face ID) → Inbox single request deny (toolbar, button, swipe) → Kernel status.
final class Jarvis4UITests: JarvisUITestCase {

  func openRepos() {
    tabRoot("Settings")
    if wait(el("open-repos"), 15, "Settings → Repos") { el("open-repos").tap() }
  }

  func addRepo(_ repo: String) -> Bool {
    openRepos()
    guard wait(el("repo-add"), 15, "Add repo") else { return false }
    el("repo-add").tap()
    let f = el("repo-url")
    guard wait(f, 15, "the repo field") else { return false }
    f.tap(); slowType(f, repo + "\n")
    return arrives(el("secure-repo-go"), 30, "the add-repo review for \(repo)")
  }

  /// a new session filed outside the app with an image: its kernel approval in Inbox checks the staged image against
  /// the signed config hash; then Reject
  static let testPNG = Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAADAAAAAgCAIAAADbtmxLAAAAQ0lEQVR42u3WsQkAMAgEQEdypIzsSFnAlJLCgy8fvEqNPNWmMttM9wMICGgd6NfgVx8ICGgfyKYGAgLyDzkdQEDLQRcnYbBqPxrSZwAAAABJRU5ErkJggg==")!
  func webSessionWithImage() {
    let (up, _) = routerRaw("POST", "api/uploads", body: Self.testPNG, headers: ["x-upload-id": "ci-web-\(tag)", "x-upload-name": "web.png"])
    XCTAssertEqual(up, 200, "[\(tag)] the upload")
    let req: [String: Any] = ["requestId": "ci-web-\(tag)", "label": "web image", "prompt": "what is in this image?", "stores": ["default"], "harness": "antigravity",
                              "permissionMode": "bypass", "attachments": ["uploadId": "ci-web-\(tag)", "files": [["name": "web.png"]]]]
    let (made, out) = routerRaw("POST", "api/sessions", body: try? JSONSerialization.data(withJSONObject: req), headers: ["Content-Type": "application/json"])
    XCTAssertEqual(made, 200, "[\(tag)] the session request: \(String(decoding: out, as: UTF8.self))")
    tabRoot("Inbox")
    guard wait(prefixed("request-review-"), 60, "the session's approval in the Inbox") else { return }
    // foreground/background stability regression check while Inbox holds a pending approval
    XCUIDevice.shared.press(.home)
    sleep(3)
    app.activate()
    XCTAssertTrue(app.wait(for: .runningForeground, timeout: 20), "[\(tag)] the app is back in the foreground")
    sleep(2)
    XCTAssertEqual(app.state, .runningForeground, "[\(tag)] still running after coming back")
    guard wait(prefixed("request-review-"), 30, "the approval still in the Inbox after coming back") else { return }
    shot("inbox-after-foreground")
    prefixed("request-review-").tap()
    guard arrives(el("secure-approve"), 30, "the kernel approval page") else { return }
    let row = el("signed-attachment-web.png")
    XCTAssertTrue(scrolledTo(row), "[\(tag)] the signed image is listed")
    let until = Date().addingTimeInterval(20)
    while row.exists && !said(row).contains("Hash matches") && Date() < until { usleep(500_000) }
    note("signed-attachment", said(row))
    XCTAssertTrue(said(row).contains("Hash matches"), "[\(tag)] the router's copy is the signed file: \(said(row))")
    XCTAssertTrue(row.label.contains("web.png"), "[\(tag)] named from the signed config")
    shot("approval-image")
    if scrolledTo(el("secure-reject")) { el("secure-reject").tap() }
    XCTAssertTrue(gone(el("secure-approve"), 30), "[\(tag)] Reject closes the approval")
    XCTAssertTrue(gone(prefixed("request-review-"), 30), "[\(tag)] the rejected approval leaves the Inbox")
  }

  /// a single repo-add request in the Inbox, denied via toolbar Deny, button Deny, and row swipe
  func inboxDenySingle() {
    func file(_ repo: String) -> String? {
      let req: [String: Any] = ["repo": repo, "explanation": "deny test (\(repo))"]
      let (code, out) = routerRaw("POST", "api/requests/repo/add", body: try? JSONSerialization.data(withJSONObject: req), headers: ["Content-Type": "application/json"])
      XCTAssertEqual(code, 200, "[\(tag)] repo request for \(repo): \(String(decoding: out, as: UTF8.self))")
      return (try? JSONSerialization.jsonObject(with: out) as? [String: Any])?["id"] as? String
    }
    func droppedOnRouter(_ id: String, _ how: String) {
      let until = Date().addingTimeInterval(20)
      var code = 0
      repeat { (code, _) = routerRaw("GET", "api/requests/\(id)"); if code == 404 { break }; usleep(500_000) } while Date() < until
      XCTAssertEqual(code, 404, "[\(tag)] \(how): the router dropped the request")
    }
    for (way, repo) in [("toolbar", "DE0CH/deny-toolbar"), ("button", "DE0CH/deny-button"), ("swipe", "DE0CH/deny-swipe")] {
      guard let id = file(repo) else { continue }
      tabRoot("Inbox")
      let row = el("request-review-\(id)")
      guard wait(row, 60, "the repo request in the Inbox (\(way))") else { continue }
      switch way {
      case "swipe":
        row.swipeLeft()
        let b = app.buttons["Deny"].firstMatch
        if wait(b, 10, "the row's swipe Deny") { b.tap() }
      default:
        row.tap()
        guard arrives(el("secure-repo-go"), 30, "the repo review from the Inbox (\(way))") else { continue }
        if way == "toolbar" {
          XCTAssertTrue(el("secure-back").label.contains("Deny"), "[\(tag)] the page's Deny")
          shot("inbox-repo-review")
          el("secure-back").tap()
        } else {
          _ = wait(el("request-caller"), 15, "request details (\(way))")
          if scrolledTo(el("request-deny")) {
            var n = 0
            while !el("request-deny").isHittable && n < 4 { app.swipeUp(); n += 1 }
            el("request-deny").tap()
          }
        }
        XCTAssertTrue(gone(el("secure-repo-go"), 30), "[\(tag)] Deny (\(way)) closes the page")
      }
      XCTAssertTrue(gone(row, 30), "[\(tag)] Deny (\(way)): the request leaves the Inbox")
      XCTAssertFalse(app.alerts.firstMatch.exists, "[\(tag)] Deny (\(way)) raised no error")
      droppedOnRouter(id, "Deny (\(way))")
    }
    shot("inbox-denied")
  }

  /// a batch of two deploy keys: the Inbox lists it once; Deny all drops both, Allow all adds both under one Face ID
  func inboxBatch(deny: Bool) {
    let names = deny ? ["batch-denied-a", "batch-denied-b"] : ["batch-one", "batch-two"]
    let req: [String: Any] = ["summary": deny ? "Two repos for a test (deny this)" : "Two repos for the batch test",
                              "items": names.map { ["intent": "repo/add", "repo": "DE0CH/\($0)", "explanation": "item \($0)"] }]
    let (code, out) = routerRaw("POST", "api/requests/batch", body: try? JSONSerialization.data(withJSONObject: req), headers: ["Content-Type": "application/json"])
    XCTAssertEqual(code, 200, "[\(tag)] the batch: \(String(decoding: out, as: UTF8.self))")
    tabRoot("Inbox")
    guard wait(prefixed("batch-review-"), 60, "the batch in the Inbox") else { return }
    XCTAssertFalse(prefixed("request-review-").exists, "[\(tag)] the batch's items aren't listed on their own")
    shot(deny ? "inbox-batch" : "inbox-batch-2")
    prefixed("batch-review-").tap()
    guard arrives(el("batch-allow"), 30, "the batch page") else { return }
    XCTAssertTrue(said(el("batch-summary")).contains("Two repos"), "[\(tag)] the caller's summary: \(said(el("batch-summary")))")
    XCTAssertTrue(el("batch-item-1").exists && el("batch-item-2").exists, "[\(tag)] both items listed")
    let until = Date().addingTimeInterval(30)
    while !el("batch-allow").isEnabled && Date() < until { usleep(500_000) }
    XCTAssertTrue(el("batch-allow").isEnabled, "[\(tag)] every item read and checked")
    if el("batch-item-signed-1").exists { el("batch-item-signed-1").tap(); sleep(1) }
    shot(deny ? "batch-review" : "batch-review-2")
    if deny {
      if scrolledTo(el("batch-deny")) { el("batch-deny").tap() }
      XCTAssertTrue(gone(el("batch-allow"), 30), "[\(tag)] Deny all closes the page")
      XCTAssertTrue(gone(prefixed("batch-review-"), 30), "[\(tag)] the batch is off the Inbox")
      return
    }
    el("batch-allow").tap()
    XCTAssertTrue(gone(el("batch-allow"), 90), "[\(tag)] Allow all signs both and closes the page")
    XCTAssertTrue(gone(prefixed("batch-review-"), 30), "[\(tag)] the batch is off the Inbox")
    openRepos()
    XCTAssertTrue(wait(el("repo-key-batch-one"), 60, "the first batch repo listed") && wait(el("repo-key-batch-two"), 30, "the second batch repo listed"),
                  "[\(tag)] both deploy keys made from one Face ID")
    shot("batch-repos")
  }

  func testWalkthrough() {
    continueAfterFailure = true
    tag = env["JARVIS4_APPEARANCE"] ?? "run"
    let kit = env["JARVIS4_KIT"] ?? ""
    app.launch()

    // ---- Kernel first-launch setup & Recover
    guard recoverKernelAtLaunch(kit) else { return }
    shot("inbox-empty")

    // ---- Settings → Stores: secrets' signed list; create one, unlock/lock default, key list + about text
    tabRoot("Settings")
    guard wait(el("open-stores"), 15, "Settings → Stores") else { return }
    el("open-stores").tap()
    wait(el("unlock-default"), 30, "the stores page")
    sleep(1)
    shot("stores")
    XCTAssertFalse(el("store-core").exists, "[\(tag)] the core's own store is not listed")
    XCTAssertTrue(el("sensitive-marked").exists, "[\(tag)] a store with a sensitive marker in the backups came back sensitive")
    XCTAssertFalse(el("sensitive-default").exists, "[\(tag)] default came back not sensitive")
    el("store-new").tap()
    answer("Create", text: "ci-notes")
    wait(el("store-ci-notes"), 20, "created store listed")
    el("unlock-default").tap()
    wait(el("lock-default"), 30, "default unlocked (secrets' signed unlocked list)")
    shot("stores-unlocked")
    XCTAssertTrue(el("lock-default").isEnabled && el("lock-default").label == "Lock", "[\(tag)] the new unlock's Lock is ready at once: \(el("lock-default").label)")
    el("lock-default").tap()
    XCTAssertTrue(gone(el("lock-default"), 30), "[\(tag)] default locked again")
    el("unlock-default").tap()
    wait(el("lock-default"), 30, "default unlocked again")
    // store detail: keys + inline about text edit + Versions page opens cleanly
    el("store-open-default").tap()
    if arrives(el("key-default-OTHER"), 20, "default's keys") {
      XCTAssertTrue(el("key-default-GITHUB_TOKEN").exists, "[\(tag)] every key of default is listed")
      XCTAssertFalse(el("key-writer-default-OTHER").exists, "[\(tag)] a recovered key isn't shown as a session's")
      el("store-about-default-edit").tap()
      let field = el("store-about-default-field")
      if wait(field, 10, "the about text box") {
        focusAndType(field, "everyday keys")
        el("store-about-default-save").tap()
        XCTAssertTrue(wait(el("store-about-default-saved"), 15, "Saved") && said(el("store-about-default")).contains("everyday keys"), "[\(tag)] the about text is saved: \(said(el("store-about-default")))")
      }
      shot("store-detail")
      if scrolledTo(el("store-versions-default")) {
        el("store-versions-default").tap()
        arrives(app.navigationBars["Versions"].firstMatch, 15, "Versions page")
        shot("store-versions")
        back()
      }
      back()
    }
    back()

    // ---- Settings → Encrypted backup
    downloadBackup(stores: 6)

    // ---- Inbox: session approval with signed image
    webSessionWithImage()

    // ---- Settings → Repos: add DE0CH/china-train (real secrets + fake minter), DE0CH/jarvis2 sensitive, remove
    if addRepo("DE0CH/china-train") {
      wait(el("signed-store"), 15, "…naming the repo's store")
      XCTAssertTrue(said(el("signed-store")).contains("github-china-train") && said(el("signed-repo")).contains("DE0CH/china-train"), "[\(tag)] what you sign names the repo and its store: \(said(el("signed-store")))")
      XCTAssertTrue(said(el("signed-sensitive")).contains("No"), "[\(tag)] signed as not sensitive: \(said(el("signed-sensitive")))")
      XCTAssertFalse(isOn(el("secure-repo-sensitive")), "[\(tag)] a repo's store isn't sensitive by default")
      shot("repo-add")
      el("secure-repo-go").tap()
      if wait(el("repo-key-china-train"), 60, "the repo listed with its deploy key") {
        XCTAssertTrue(el("repo-key-china-train").label.contains("github-china-train"), "[\(tag)] the key lives in github-china-train")
        shot("repo-added")
      }
    }
    if addRepo("DE0CH/jarvis2") {
      wait(el("signed-store"), 15, "…naming github-jarvis2")
      sleep(1)
      XCTAssertTrue(said(el("signed-store")).contains("github-jarvis2") && said(el("signed-sensitive")).contains("Yes"), "[\(tag)] signed as sensitive: \(said(el("signed-store"))) / \(said(el("signed-sensitive")))")
      XCTAssertTrue(isOn(el("secure-repo-sensitive")), "[\(tag)] Jarvis 4's own repo comes up sensitive")
      shot("repo-sensitive")
      el("secure-back").tap()
    }
    openRepos()
    if wait(el("repo-remove-china-train"), 30, "Remove on the repo") {
      el("repo-remove-china-train").tap()
      if arrives(el("secure-repo-go"), 30, "the remove-repo review") {
        shot("repo-remove")
        el("secure-repo-go").tap()
        XCTAssertTrue(gone(el("repo-key-china-train"), 60), "[\(tag)] the repo is off the list after remove")
      }
    }

    // ---- Inbox: batch of two deploy keys (deny all, then allow all under one Face ID)
    inboxBatch(deny: true)
    inboxBatch(deny: false)

    // ---- Inbox: single request denied via toolbar, button, swipe
    inboxDenySingle()

    // ---- Settings → Kernel status check
    tabRoot("Settings")
    scrolledTo(el("open-kernel"))
    if wait(el("open-kernel"), 15, "Settings → Kernel") {
      el("open-kernel").tap()
      arrives(el("kernel-configured"), 15, "Kernel status")
      let kernelDeadline = Date().addingTimeInterval(15)
      while Date() < kernelDeadline && (!said(el("kernel-configured")).contains("Yes") || !said(el("kernel-roster")).contains("Signed") || !said(el("kernel-root")).contains("Signed")) {
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))
      }
      XCTAssertTrue(said(el("kernel-configured")).contains("Yes"), "[\(tag)] kernel-configured: \(said(el("kernel-configured")))")
      XCTAssertTrue(said(el("kernel-roster")).contains("Signed"), "[\(tag)] kernel-roster: \(said(el("kernel-roster")))")
      XCTAssertTrue(said(el("kernel-root")).contains("Signed"), "[\(tag)] kernel-root: \(said(el("kernel-root")))")
      shot("kernel-ready")
      back()
    }
    app.terminate()
  }
}

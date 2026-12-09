import CryptoKit
import XCTest

/// What every UI test of Jarvis Key shares: elements by accessibility id, waits that leave evidence, the blank-screen
/// checks (a screen with no navigation bar, tab bar or sheet for over 1.5 s, or a near-uniform screenshot), tabs,
/// alerts, and kernel first-launch recovery against `ios-ci kernel-bridge`.
class JarvisUITestCase: XCTestCase {
  let app = XCUIApplication()
  let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
  let env = ProcessInfo.processInfo.environment
  var tag = "run"
  var step = 0

  // ---- evidence ----
  func shot(_ name: String, checkBlank: Bool = true) {
    step += 1
    let s = XCUIScreen.main.screenshot()
    let a = XCTAttachment(screenshot: s)
    a.name = String(format: "%@-%02d-%@", tag, step, name); a.lifetime = .keepAlways; add(a)
    if checkBlank { XCTAssertFalse(Self.blank(s.image), "[\(tag)] blank screen at \(name)") }
  }
  func note(_ name: String, _ text: String) { let a = XCTAttachment(string: text); a.name = "\(tag)-\(name)"; a.lifetime = .keepAlways; add(a) }
  /// a blank screen: below the status bar, fewer than 0.2% of the sampled pixels differ from the background colour
  static func blank(_ img: UIImage) -> Bool {
    guard let cg = img.cgImage, let data = cg.dataProvider?.data, let p = CFDataGetBytePtr(data) else { return false }
    let bpr = cg.bytesPerRow, bpp = cg.bitsPerPixel / 8
    let y0 = cg.height * 12 / 100
    let bg = (Int(p[y0 * bpr + 4 * bpp]), Int(p[y0 * bpr + 4 * bpp + 1]), Int(p[y0 * bpr + 4 * bpp + 2]))
    var n = 0, differ = 0
    for y in stride(from: y0, to: cg.height, by: 4) {
      for x in stride(from: 0, to: cg.width, by: 4) {
        let o = y * bpr + x * bpp
        n += 1
        if abs(Int(p[o]) - bg.0) > 24 || abs(Int(p[o + 1]) - bg.1) > 24 || abs(Int(p[o + 2]) - bg.2) > 24 { differ += 1 }
      }
    }
    return n > 0 && differ * 500 < n
  }

  // ---- elements ----
  func el(_ id: String) -> XCUIElement { app.descendants(matching: .any).matching(identifier: id).firstMatch }
  func prefixed(_ p: String) -> XCUIElement { app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH %@", p)).firstMatch }
  /// what a row says: its label and its value (a LabeledContent row may expose its value separately)
  func said(_ e: XCUIElement) -> String { e.label + " " + ((e.value as? String) ?? "") }
  func labelled(_ text: String) -> XCUIElement { app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch }
  @discardableResult func wait(_ e: XCUIElement, _ s: TimeInterval, _ what: String) -> Bool {
    let ok = e.waitForExistence(timeout: s)
    XCTAssertTrue(ok, "[\(tag)] \(what)")
    if !ok {
      note("tree-\(what)", app.debugDescription); shot("missing-" + what.replacingOccurrences(of: " ", with: "-"), checkBlank: false)
      errorDetail(what)
    }
    return ok
  }
  /// a page that shows an error with Details: open them and keep the text, so a failed run says why
  func errorDetail(_ what: String) {
    let d = el("secure-error-details")
    guard d.exists else { return }
    if !el("secure-error-detail").exists { d.tap() }
    if el("secure-error-detail").waitForExistence(timeout: 3) { note("error-detail-\(what)", el("secure-error-detail").label) }
  }
  func gone(_ e: XCUIElement, _ s: TimeInterval) -> Bool {
    let until = Date().addingTimeInterval(s)
    while e.exists && Date() < until { usleep(300_000) }
    return !e.exists
  }
  /// something the app draws is on screen: a navigation bar, the tab bar, or an alert
  var somethingDrawn: Bool { app.navigationBars.firstMatch.exists || app.tabBars.firstMatch.exists || app.alerts.firstMatch.exists }
  /// after a transition: `target` must come up within `s` seconds, and the screen may never be blank (nothing drawn)
  /// for longer than `blank` seconds on the way.
  @discardableResult func arrives(_ target: XCUIElement, _ s: TimeInterval, _ what: String, blank: TimeInterval = 1.5) -> Bool {
    let until = Date().addingTimeInterval(s)
    var blankSince: Date?
    while Date() < until {
      if target.exists { return true }
      if somethingDrawn { blankSince = nil } else if blankSince == nil { blankSince = Date() }
      if let b = blankSince, Date().timeIntervalSince(b) > blank {
        shot("blank-" + what.replacingOccurrences(of: " ", with: "-"), checkBlank: false)
        XCTFail("[\(tag)] blank screen for over \(blank) s on the way to \(what)")
        return target.waitForExistence(timeout: max(0, until.timeIntervalSinceNow))
      }
      usleep(1_000_000)
    }
    XCTFail("[\(tag)] \(what) didn't come up within \(Int(s)) s")
    note("tree-\(what)", app.debugDescription)
    shot("missing-" + what.replacingOccurrences(of: " ", with: "-"), checkBlank: false)
    return false
  }

  // ---- the app's furniture ----
  func tab(_ name: String) {
    let b = app.tabBars.buttons[name]
    if b.waitForExistence(timeout: 10) { b.tap() } else { XCTFail("[\(tag)] no tab \(name)"); note("tree-tab-\(name)", app.debugDescription) }
  }
  /// a tab at its first screen: select it, then tap it again (iOS pops a selected tab's stack to its root)
  func tabRoot(_ name: String) {
    tab(name)
    let b = app.tabBars.buttons[name]
    if b.exists { b.tap(); usleep(600_000) }
    for _ in 0..<4 {
      let back = app.navigationBars.buttons["BackButton"].firstMatch
      guard back.waitForExistence(timeout: 1) else { break }
      back.tap(); usleep(600_000)
    }
  }
  /// back one screen in the current navigation stack
  func back() {
    let b = app.navigationBars.buttons.element(boundBy: 0)
    if b.waitForExistence(timeout: 5) { b.tap() }
  }
  /// answer the app's alert: type `text` into its field when given, then tap `button`
  @discardableResult func answer(_ button: String, text: String? = nil, timeout: TimeInterval = 20) -> Bool {
    let alert = app.alerts.firstMatch
    guard wait(alert, timeout, "an alert for \(button)") else { return false }
    if let text {
      let f = alert.textFields.firstMatch
      if f.waitForExistence(timeout: 5) { f.tap(); f.typeText(text) }
    }
    let b = alert.buttons.matching(NSPredicate(format: "label == %@", button)).firstMatch
    guard wait(b, 5, "alert button \(button)") else { return false }
    b.tap()
    return true
  }
  func focusAndType(_ e: XCUIElement, _ text: String) {
    for _ in 1...4 {
      if e.exists && e.frame.minY < 140 {
        let a = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.45)), b = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.6))
        a.press(forDuration: 0.1, thenDragTo: b)
        sleep(1)
      } else if e.exists && (!e.isHittable || e.frame.maxY > app.frame.height - 140) {
        let a = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.65)), b = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.35))
        a.press(forDuration: 0.1, thenDragTo: b)
        sleep(1)
      }
      if e.isHittable { e.tap() }
      if (e.value(forKey: "hasKeyboardFocus") as? Bool) == true { break }
      sleep(1)
      if (e.value(forKey: "hasKeyboardFocus") as? Bool) == true { break }
    }
    e.typeText(text)
  }
  func slowType(_ e: XCUIElement, _ text: String) { for ch in text { e.typeText(String(ch)); usleep(120_000) } }
  @discardableResult func scrolledTo(_ e: XCUIElement, max: Int = 6) -> Bool {
    var n = 0
    while !e.exists && n < max { app.swipeUp(); n += 1 }
    return e.exists
  }
  @discardableResult func scrolledUpTo(_ e: XCUIElement, max: Int = 6) -> Bool {
    var n = 0
    while !e.exists && n < max { app.swipeDown(velocity: .slow); n += 1 }
    return e.exists
  }
  func isOn(_ e: XCUIElement) -> Bool { (e.value as? String) == "1" || e.isSelected }

  /// Settings → Encrypted backup: download (the signatures checked, nothing opened), then Save file… opens the system
  /// share sheet, which is closed again.
  @discardableResult func downloadBackup(stores: Int? = nil) -> Bool {
    tabRoot("Settings")
    scrolledTo(el("open-backup"))
    guard wait(el("open-backup"), 15, "Settings → Encrypted backup") else { return false }
    el("open-backup").tap()
    guard arrives(el("backup-download"), 15, "the encrypted backup page") else { return false }
    shot("backup")
    el("backup-download").tap()
    let valid = el("backup-valid"), invalid = el("backup-invalid")
    let until = Date().addingTimeInterval(60)
    while !valid.exists && !invalid.exists && !el("backup-error").exists && Date() < until { usleep(300_000) }
    if el("backup-error").exists { XCTFail("[\(tag)] the backup download failed: \(el("backup-error").label)") }
    XCTAssertTrue(valid.exists, "[\(tag)] every backup signature is valid (\(invalid.exists ? said(invalid) : "no answer"))")
    if let stores { XCTAssertTrue(said(el("backup-stores")).contains("\(stores)"), "[\(tag)] the page counts \(stores) stores: \(said(el("backup-stores")))") }
    let ok = valid.exists
    shot("backup-checked")
    if scrolledTo(el("backup-share")) {
      let sheet = [app.otherElements["ActivityListView"], app.buttons["Close"], app.buttons["close"],
                   app.cells.matching(NSPredicate(format: "label CONTAINS 'Save to Files'")).firstMatch,
                   app.buttons.matching(NSPredicate(format: "label CONTAINS 'Save to Files'")).firstMatch]
      var up = false
      for _ in 0..<2 where !up {
        el("backup-share").tap()
        let until = Date().addingTimeInterval(15)
        while !up && Date() < until { up = sheet.contains { $0.exists }; if !up { usleep(500_000) } }
      }
      shot("backup-share-sheet", checkBlank: false)
      if !up { note("share-sheet-tree", app.debugDescription) }
      XCTAssertTrue(up, "[\(tag)] Save file… opens the share sheet")
      let close = app.buttons.matching(NSPredicate(format: "label == 'Close' OR identifier == 'Close' OR label == 'close'")).firstMatch
      if close.exists { close.tap() } else if up { app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.08)).tap() }
      XCTAssertTrue(el("backup-share").waitForExistence(timeout: 20) && el("backup-share").isHittable, "[\(tag)] the share sheet closes")
    } else { XCTFail("[\(tag)] no Save file… after the download") }
    back()
    return ok
  }

  // ---- HTTP helpers against the local router and kernel-bridge on the CI runner ----
  func rawHTTP(_ urlString: String, method: String, body: Data? = nil, headers: [String: String] = [:]) -> (Int, Data) {
    var r = URLRequest(url: URL(string: urlString)!)
    r.httpMethod = method; r.httpBody = body
    for (k, v) in headers { r.setValue(v, forHTTPHeaderField: k) }
    nonisolated(unsafe) var out: (Int, Data) = (0, Data())
    let done = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: r) { d, resp, _ in out = ((resp as? HTTPURLResponse)?.statusCode ?? 0, d ?? Data()); done.signal() }.resume()
    _ = done.wait(timeout: .now() + 30)
    return out
  }

  func routerRaw(_ method: String, _ path: String, body: Data? = nil, headers: [String: String] = [:]) -> (Int, Data) {
    rawHTTP("http://127.0.0.1:18080/" + path, method: method, body: body, headers: headers)
  }

  func routerJSON(_ method: String, _ path: String, _ body: String? = nil) -> (Int, [String: Any]) {
    let (s, d) = routerRaw(method, path, body: body.map { Data($0.utf8) }, headers: ["Content-Type": "application/json"])
    return (s, (try? JSONSerialization.jsonObject(with: d) as? [String: Any]) ?? [:])
  }

  func sig(_ k: P256.Signing.PrivateKey, _ text: String) -> String {
    (try? k.signature(for: Data(text.utf8)).derRepresentation.base64EncodedString()) ?? ""
  }

  /// a /setup call as infra/setup.py signs it: "<METHOD> <path> <unix time> <sha256hex body>"
  func setupCall(_ k: P256.Signing.PrivateKey, _ method: String, _ path: String, _ body: [String: Any]? = nil) -> (Int, Data) {
    let raw = body.flatMap { try? JSONSerialization.data(withJSONObject: $0) } ?? Data()
    let t = String(Int(Date().timeIntervalSince1970))
    let sum = SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
    var headers = ["X-Setup-Time": t, "X-Setup-Sig": sig(k, "\(method) \(path) \(t) \(sum)")]
    if body != nil { headers["Content-Type"] = "application/json" }
    return routerRaw(method, String(path.dropFirst()), body: body != nil ? raw : nil, headers: headers)
  }

  /// First-launch kernel setup against `ios-ci kernel-bridge` (127.0.0.1:18310) + `NO_CORE=1` router (127.0.0.1:18080):
  /// registers the app's root key, bootstraps real `secrets` + pending roster, recovers all backups with `kit`, signs
  /// the roster & root grant, and returns to the main Inbox tab.
  @discardableResult func recoverKernelAtLaunch(_ kit: String) -> Bool {
    guard let pem = env["JARVIS4_SETUP_KEY"], let sk = try? P256.Signing.PrivateKey(pemRepresentation: pem) else {
      XCTFail("[\(tag)] missing TEST_RUNNER_JARVIS4_SETUP_KEY"); return false
    }
    guard arrives(el("kernel-root-register"), 60, "Kernel setup on first launch") else { return false }
    el("kernel-root-register").tap()
    let regDone = NSPredicate(format: "label CONTAINS 'Registered'")
    expectation(for: regDone, evaluatedWith: el("kernel-root-key-router"))
    waitForExpectations(timeout: 30)

    // Read the registered root key from the router, bootstrap kernel-bridge (writes root.pub + spawns real secrets),
    // and file the setup-signed pending roster with the router.
    let (rs, rdata) = setupCall(sk, "GET", "/setup/kernel/root-key")
    guard rs == 200, let rjson = try? JSONSerialization.jsonObject(with: rdata) as? [String: Any],
          let rootKey = rjson["rootKey"] as? String, !rootKey.isEmpty else {
      XCTFail("[\(tag)] GET /setup/kernel/root-key failed (HTTP \(rs)): \(String(decoding: rdata, as: UTF8.self))")
      return false
    }
    let bootBody = try? JSONSerialization.data(withJSONObject: ["rootKey": rootKey])
    let (bs, bdata) = rawHTTP("http://127.0.0.1:18310/_bootstrap", method: "POST", body: bootBody, headers: ["Content-Type": "application/json"])
    guard bs == 200, let bjson = try? JSONSerialization.jsonObject(with: bdata) as? [String: Any],
          let copy = bjson["copy"] as? String, let payload = bjson["payload"] as? String else {
      XCTFail("[\(tag)] kernel-bridge /_bootstrap failed (HTTP \(bs)): \(String(decoding: bdata, as: UTF8.self))")
      return false
    }
    let (fs, fdata) = setupCall(sk, "POST", "/setup/kernel/roster", ["copy": copy, "payload": payload, "setupSig": sig(sk, payload)])
    guard fs == 200 else {
      XCTFail("[\(tag)] POST /setup/kernel/roster failed (HTTP \(fs)): \(String(decoding: fdata, as: UTF8.self))")
      return false
    }

    // Close the first-launch sheet and re-open Settings → Kernel so KernelSetupView reloads with root.pub + pending roster.
    el("kernel-close").tap()
    guard arrives(app.tabBars.firstMatch, 15, "the tabs after Close") else { return false }
    tabRoot("Settings")
    scrolledTo(el("open-kernel"))
    guard wait(el("open-kernel"), 15, "Settings → Kernel") else { return false }
    el("open-kernel").tap()
    guard arrives(el("kernel-kit"), 30, "Kernel Step 1 recovery kit field") else { return false }

    // Recover secrets from the seeded backups using the test kit (also signs the roster with RootKey)
    scrolledTo(el("kernel-kit"))
    focusAndType(el("kernel-kit"), kit)
    guard scrolledTo(el("kernel-recover")) else { XCTFail("[\(tag)] kernel-recover button"); return false }
    el("kernel-recover").tap()

    // Wait for Step 2 (Sign the root grant) once recover + roster signing complete
    let rootSign = el("kernel-root-sign")
    let until = Date().addingTimeInterval(90)
    while !rootSign.exists && !el("kernel-error").exists && Date() < until {
      scrolledTo(rootSign, max: 2)
      if !rootSign.exists { usleep(500_000) }
    }
    if el("kernel-error").exists {
      XCTFail("[\(tag)] kernel recover failed: \(el("kernel-error").label)")
      return false
    }
    guard wait(rootSign, 15, "Step 2: Sign the root grant") else { return false }
    rootSign.tap()
    guard wait(el("kernel-root-confirm"), 15, "Sign the root grant confirmation") else { return false }
    el("kernel-root-confirm").tap()

    scrolledUpTo(el("kernel-root"))
    let signed = NSPredicate(format: "label CONTAINS 'Signed'")
    expectation(for: signed, evaluatedWith: el("kernel-root"))
    waitForExpectations(timeout: 30)
    back()
    tabRoot("Inbox")
    return arrives(app.navigationBars["Inbox"].firstMatch, 15, "Inbox after kernel setup")
  }
}

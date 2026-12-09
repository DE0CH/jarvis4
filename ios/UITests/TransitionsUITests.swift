import XCTest

/// Every navigation of Jarvis Key, recorded on video by transitions.yml (light and dark): tabs (Inbox, Settings),
/// pushes and pops (Back and edge swipe: Stores, Repos → Add repo, Encrypted backup, Kernel), review sheet in and out,
/// background/foreground, and relaunch. Each step must land on its target with no blank screen over 1.5 s.
final class TransitionsUITests: JarvisUITestCase {
  func edgeSwipeBack() {
    let w = app.windows.firstMatch
    w.coordinate(withNormalizedOffset: CGVector(dx: 0.01, dy: 0.5)).press(forDuration: 0.05, thenDragTo: w.coordinate(withNormalizedOffset: CGVector(dx: 0.9, dy: 0.5)))
  }

  func testTransitions() {
    continueAfterFailure = true
    tag = "transitions-" + (env["JARVIS4_APPEARANCE"] ?? "run")
    app.launch()
    guard recoverKernelAtLaunch(env["JARVIS4_KIT"] ?? "") else { return }
    shot("inbox")

    // tabs, each twice
    for _ in 0..<2 {
      for (t, target) in [("Settings", "Settings"), ("Inbox", "Inbox")] {
        tab(t)
        arrives(app.navigationBars[target].firstMatch, 10, "the \(t) tab")
      }
    }

    // Settings pushes & pops (Back and edge swipe): Stores, Repos → Add repo, Encrypted backup, Kernel
    tab("Settings")
    for (link, title) in [("open-stores", "Stores"), ("open-repos", "Repos"), ("open-backup", "Encrypted backup"), ("open-kernel", "Kernel")] {
      scrolledTo(el(link))
      guard wait(el(link), 10, link) else { continue }
      el(link).tap()
      arrives(app.navigationBars[title].firstMatch, 15, title)
      shot(title.lowercased().replacingOccurrences(of: " ", with: "-"))
      if title == "Repos", el("repo-add").waitForExistence(timeout: 5) {
        el("repo-add").tap()
        arrives(el("repo-url"), 10, "Add repo")
        edgeSwipeBack()
        arrives(app.navigationBars["Repos"].firstMatch, 10, "Repos again")
      }
      if title == "Stores" || title == "Kernel" { edgeSwipeBack() } else { back() }
      arrives(app.navigationBars["Settings"].firstMatch, 10, "Settings after \(title)")
    }

    // the Face ID review sheet: Add repo → RepoKeyView → Cancel
    tab("Settings")
    el("open-repos").tap()
    if wait(el("repo-add"), 10, "Add repo") {
      el("repo-add").tap()
      let f = el("repo-url")
      if wait(f, 10, "repo field") {
        f.tap(); slowType(f, "DE0CH/china-train\n")
        if arrives(el("secure-repo-go"), 30, "the add-repo review") {
          shot("review")
          el("secure-back").tap()
          arrives(el("repo-url"), 10, "Add repo after Cancel")
        }
      }
      back(); back()
    }

    // background + foreground + relaunch
    tab("Inbox")
    XCUIDevice.shared.press(.home)
    sleep(3)
    app.activate()
    arrives(app.navigationBars["Inbox"].firstMatch, 10, "Inbox after the background")
    shot("after-background")
    app.terminate()
    app.launch()
    arrives(app.navigationBars["Inbox"].firstMatch, 30, "Inbox after a relaunch")
    XCTAssertFalse(el("kernel-root-register").exists, "[\(tag)] no first-launch Kernel setup after a relaunch")
    shot("after-relaunch")
    app.terminate()
  }
}

// The app's kernel code (Security/KernelSetup.swift, with CoreCrypto and CoreSetup) against the REAL kernel secrets and
// spawner binaries (rust/kernel secrets and spawner, started with KERNEL_ROOT = the public half of the root key this
// test plays) and the documents as the kernel makes them (`ios-ci vectors` and `ios-ci rostervec` over rust/sig, rust/doc):
// the roster (the setup key's pending one checked, its payload byte for byte the kernel's Roster::payload, the root key's
// signature taken by the real components, secrets' boot keys replaced by the kit-derived ones), secrets' identity
// checked against it (and refused when only the setup key vouches for a claimed secrets), the claim with the
// kit-derived keys and the root key, the split-key unlock, the keys statement; then the cert checks the approval
// pages make before Face ID, and their refusals.
// Configuration (env): KERNEL_SECRETS, KERNEL_SPAWNER (their URLs), KERNEL_ROOT_PEM (the root key the components were
// started with, PEM), KERNEL_ROSTERVEC (ios-ci run as rostervec), KERNEL_VECTORS (`ios-ci vectors`' output).
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

let env = ProcessInfo.processInfo.environment
func need(_ k: String) -> String { guard let v = env[k], !v.isEmpty else { print("missing \(k)"); exit(2) }; return v }
let secrets = need("KERNEL_SECRETS"), spawner = need("KERNEL_SPAWNER")
let root = try! P256.Signing.PrivateKey(pemRepresentation: try! String(contentsOfFile: need("KERNEL_ROOT_PEM"), encoding: .utf8))
let rootPub = root.publicKey.x963Representation.base64EncodedString()
let rostervec = need("KERNEL_ROSTERVEC")
let vectors = try! JSONDecoder().decode([String: String].self, from: try! Data(contentsOf: URL(fileURLWithPath: need("KERNEL_VECTORS"))))
var failures = 0
setvbuf(stdout, nil, _IOLBF, 0)
func check(_ ok: Bool, _ what: String) { print((ok ? "ok   " : "FAIL ") + what); if !ok { failures += 1 } }
func throwsErr(_ fn: () throws -> Void) -> Bool { do { try fn(); return false } catch { return true } }
func call(_ base: String, _ path: String, _ body: Any? = nil) -> (Int, Data) {
  var r = URLRequest(url: URL(string: base + path)!)
  if let body { r.httpBody = try! JSONSerialization.data(withJSONObject: body); r.httpMethod = "POST"; r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
  let sem = DispatchSemaphore(value: 0)
  nonisolated(unsafe) var out: (Int, Data) = (0, Data())
  URLSession.shared.dataTask(with: r) { d, resp, _ in out = ((resp as? HTTPURLResponse)?.statusCode ?? 0, d ?? Data()); sem.signal() }.resume()
  sem.wait()
  return out
}
func call(_ path: String, _ body: Any? = nil) -> (Int, Data) { call(secrets, path, body) }
func doc(_ d: Data) -> SignedDoc { try! JSONDecoder().decode(SignedDoc.self, from: d) }
/// rostervec (the kernel's rust/sig, through ios-ci): stdin in, stdout out, exit status
func kernelSide(_ args: [String], _ input: Data) -> (Int32, String) {
  let p = Process(); p.executableURL = URL(fileURLWithPath: rostervec); p.arguments = args
  let i = Pipe(), o = Pipe(); p.standardInput = i; p.standardOutput = o; p.standardError = FileHandle.nullDevice
  try! p.run(); i.fileHandleForWriting.write(input); try! i.fileHandleForWriting.close()
  let out = o.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
  return (p.terminationStatus, String(decoding: out, as: UTF8.self))
}
func json(_ v: some Encodable) -> Data { try! JSONEncoder().encode(v) }
func rootSigned(_ payload: String, by k: P256.Signing.PrivateKey = root) -> SignedDoc {
  SignedDoc(payload: payload, sig: try! k.signature(for: Data(payload.utf8)).derRepresentation.base64EncodedString())
}
let other = P256.Signing.PrivateKey()
let otherPub = other.publicKey.x963Representation.base64EncodedString()

// ---- the setup session's pending roster: secrets' and the spawner's boot keys, signed with the setup key ----
func identity() -> KernelSetup.Identity { try! JSONDecoder().decode(KernelSetup.Identity.self, from: call("/identity").1) }
let id0 = identity()
let spDoc = doc(call(spawner, "/identity").1)
struct CI: Decodable { let role: String; let signingKey: String; let agreementKey: String }
let sp = try! JSONDecoder().decode(CI.self, from: Data(spDoc.payload.utf8))
let members = [KernelRoster.Member(role: "spawner", signingKey: sp.signingKey, agreementKey: sp.agreementKey),
               KernelRoster.Member(role: "secrets", signingKey: id0.signingKey, agreementKey: id0.agreementKey)]
let bootPayload = KernelRoster.payload(copy: "blue", members: members)
struct In: Encodable { let copy: String; let members: [KernelRoster.Member] }
let kernelPayload = kernelSide([], json(In(copy: "blue", members: members)))
check(kernelPayload.0 == 0 && kernelPayload.1 == bootPayload, "the roster's payload is byte for byte the kernel's Roster::payload (members sorted by role)")
// retired keys and secretsBoot (the copy a release landed on: docs/PLAN-cluster.md "Releases: the copy flip")
let retiredM = [KernelRoster.Member(role: "mover", signingKey: sp.agreementKey, agreementKey: sp.signingKey),
                KernelRoster.Member(role: "merger", signingKey: id0.agreementKey, agreementKey: id0.signingKey)]
let bootM = KernelRoster.Member(role: "secrets", signingKey: sp.agreementKey, agreementKey: id0.agreementKey)
struct InFull: Encodable { let copy: String; let members: [KernelRoster.Member]; let retired: [KernelRoster.Member]; let secretsBoot: KernelRoster.Member }
let fullPayload = KernelRoster.payload(copy: "green", members: members, retired: retiredM, secretsBoot: bootM)
let kernelFull = kernelSide([], json(InFull(copy: "green", members: members, retired: retiredM, secretsBoot: bootM)))
check(kernelFull.0 == 0 && kernelFull.1 == fullPayload, "…and with retired keys (sorted by role, then key) and secretsBoot")
check((try? KernelRoster.parse(fullPayload)).map { $0.retired.count == 2 && $0.secretsBoot == bootM } == true, "…which read back as such")
check(throwsErr { _ = try KernelRoster.parse(KernelRoster.payload(copy: "green", members: members, retired: [KernelRoster.Member(role: "secrets", signingKey: sp.agreementKey, agreementKey: sp.signingKey)])) },
      "…but secrets is never retired")
let setup = P256.Signing.PrivateKey()
let setupPub = setup.publicKey.x963Representation.base64EncodedString()
let filed = KernelRoster.Pending(copy: "blue", payload: bootPayload, setupSig: try! setup.signature(for: Data(bootPayload.utf8)).derRepresentation.base64EncodedString())
let pending = try? KernelRoster.pending(filed, setupKey: setupPub)
check(pending?.members.map(\.role) == ["secrets", "spawner"] && pending?.copy == "blue", "the pending roster checks against the setup key and lists its members")
check(throwsErr { _ = try KernelRoster.pending(filed, setupKey: otherPub) }, "…not against another setup key")
check(throwsErr { _ = try KernelRoster.pending(KernelRoster.Pending(copy: "green", payload: filed.payload, setupSig: filed.setupSig), setupKey: setupPub) }, "…not for another kernel copy")
let spaced = bootPayload.replacingOccurrences(of: ",\"members\"", with: ", \"members\"")
check(throwsErr { _ = try KernelRoster.pending(KernelRoster.Pending(copy: "blue", payload: spaced, setupSig: try! setup.signature(for: Data(spaced.utf8)).derRepresentation.base64EncodedString()), setupKey: setupPub) },
      "…not a payload other than the canonical one, even signed")
let unsorted = { () -> String in
  let ms = members.sorted { $0.role > $1.role }.map { "{\"role\":\"\($0.role)\",\"signingKey\":\"\($0.signingKey)\",\"agreementKey\":\"\($0.agreementKey)\"}" }
  return "{\"kind\":\"kernel-roster\",\"copy\":\"blue\",\"members\":[\(ms.joined(separator: ","))]}"
}()
check(throwsErr { _ = try KernelRoster.parse(unsorted) }, "…nor members out of order")

// ---- secrets' identity, before the claim: only the pending roster vouches for it ----
let c0 = try? KernelSetup.check(id0, KernelSetup.Anchors(pending: pending))
check(c0 != nil && c0?.state.master == "", "secrets' boot keys are the pending roster's and it is empty")
check(throwsErr { _ = try KernelSetup.check(id0, KernelSetup.Anchors()) }, "…nothing vouches without a roster")
check(throwsErr { _ = try KernelSetup.check(KernelSetup.Identity(signingKey: id0.agreementKey, agreementKey: id0.signingKey, state: id0.state), KernelSetup.Anchors(pending: pending)) }, "…not for other keys")
check(KernelSetup.unclaimed(id0) == c0?.keys, "an empty secrets reads as unclaimed")
let spk0 = try? KernelSetup.component(spDoc, role: "spawner", roster: pending!)
check(spk0 != nil, "the spawner's identity is its roster member's")
check(throwsErr { _ = try KernelSetup.component(spDoc, role: "secrets", roster: pending!) }, "…not as another role")

// ---- the claim: a Recover with one store, the kit's derived keys, the root key ----
let master = MasterKey.generate()
let phoneSig = P256.Signing.PrivateKey(), phoneAgree = P256.KeyAgreement.PrivateKey()
let phone = PublicKeys(signingKey: phoneSig.publicKey.x963Representation.base64EncodedString(), agreementKey: phoneAgree.publicKey.x963Representation.base64EncodedString())
let seed = KernelContinuity.seed(master)
let derived = try! KernelContinuity.keys(seed: seed)
// the store key P + K: the app computes it (secrets signs none), the same sum as the kernel's store_key
check((try? CoreCrypto.storeKey(phone: vectors["storeKeyPhone"]!, secrets: vectors["storeKeySecrets"]!)) == vectors["storeKey"], "P + K is the kernel's sum")
check((try? CoreCrypto.storeKey(phone: vectors["storeKeyTwice"]!, secrets: vectors["storeKeyTwice"]!)) == vectors["storeKeyDouble"], "…and P + P its doubling")
check(throwsErr { _ = try CoreCrypto.storeKey(phone: "AAAA", secrets: vectors["storeKeySecrets"]!) }, "…not for a key that isn't a point")
check(call("/store-key", ["phone": phone.agreementKey]).0 == 404, "secrets answers no store key")
let sk = try! CoreCrypto.storeKey(phone: phone.agreementKey, secrets: derived.agreementKey)
let stores = [RecoveredStore(name: "default", values: ["A": "1", "B": "2"], sensitive: false)]
let bundle = try! KernelSetup.bundle(stores, storeKey: sk, seed: seed)
let k0 = c0!.keys
// refused: signed by another key, for another secrets, a phone key as the root key
var bad = try! KernelSetup.claim(secrets: k0, phone: phone, root: rootPub, master: master, bundle: bundle, identity: derived)
bad["masterSig"] = try! MasterKey.generate().sign(bad["statement"] as! String)
check(call("/claim", bad).0 == 403, "a claim not signed by its master key is refused")
check(call("/claim", try! KernelSetup.claim(secrets: k0, phone: phone, root: phone.signingKey, master: master, bundle: bundle, identity: derived)).0 == 400, "…the phone's key as the root key too")
check(call("/claim", try! KernelSetup.claim(secrets: PublicKeys(signingKey: derived.signingKey, agreementKey: k0.agreementKey), phone: phone, root: rootPub, master: master, bundle: bundle, identity: derived)).0 == 403, "…and a claim for another secrets")
let (code, _) = call("/claim", try! KernelSetup.claim(secrets: k0, phone: phone, root: rootPub, master: master, bundle: bundle, identity: derived))
check(code == 200, "the claim goes through")
let id1 = identity()
let c1 = try? KernelSetup.check(id1, KernelSetup.Anchors(pinned: derived))
check(c1?.keys == derived, "secrets now answers with the keys the kit derives (Swift and the kernel derive the same)")
check(throwsErr { _ = try KernelSetup.check(id1, KernelSetup.Anchors(pending: KernelRoster.replacing(pending!, role: "secrets", with: derived))) },
      "…which the setup key alone can't vouch for once claimed")
check(KernelSetup.unclaimed(id1) == nil, "a claimed secrets doesn't read as unclaimed")

// ---- the root key's roster: the pending one with secrets' derived keys, taken by the real components ----
let signedR = try! KernelRoster.replacing(pending!, role: "secrets", with: derived)
check(signedR.member("spawner") == pending!.member("spawner") && signedR.member("secrets") == derived, "the replaced roster keeps every other member")
check(throwsErr { try KernelSetup.signable(pending!, pinned: derived, unclaimed: []) }, "the root key won't sign a roster naming secrets' old boot keys")
check(!throwsErr { try KernelSetup.signable(signedR, pinned: derived, unclaimed: []) }, "…and signs the one with the keys it pinned")
check(!throwsErr { try KernelSetup.signable(pending!, pinned: nil, unclaimed: [c0!.keys]) }, "…or one naming an empty secrets")
// the other copy's roster, which takes over from signedR: the pinned secrets, an empty one as secretsBoot, every other
// serving member retired
let freshS = P256.Signing.PrivateKey(), freshA = P256.KeyAgreement.PrivateKey()
let newSp = KernelRoster.Member(role: "spawner", signingKey: freshS.publicKey.x963Representation.base64EncodedString(), agreementKey: freshA.publicKey.x963Representation.base64EncodedString())
let oldSp = signedR.members.first { $0.role == "spawner" }!
let derivedM = KernelRoster.Member(role: "secrets", signingKey: derived.signingKey, agreementKey: derived.agreementKey)
let bootK = KernelRoster.Member(role: "secrets", signingKey: c0!.keys.signingKey, agreementKey: c0!.keys.agreementKey)
let takeover = KernelRoster.Roster(copy: "green", members: [derivedM, newSp], retired: [oldSp], secretsBoot: bootK)
check(!throwsErr { try KernelSetup.signable(takeover, pinned: derived, unclaimed: [c0!.keys], current: signedR) }, "the root key signs the other copy's roster that takes over")
check(throwsErr { try KernelSetup.signable(KernelRoster.Roster(copy: "green", members: [derivedM, newSp], secretsBoot: bootK), pinned: derived, unclaimed: [c0!.keys], current: signedR) },
      "…not one that doesn't retire the serving spawner")
check(throwsErr { try KernelSetup.signable(KernelRoster.Roster(copy: "green", members: [derivedM, newSp], retired: [oldSp]), pinned: derived, unclaimed: [c0!.keys], current: signedR) },
      "…nor one naming no empty secrets to take over")
check(throwsErr { try KernelSetup.signable(takeover, pinned: derived, unclaimed: [], current: signedR) }, "…nor one whose secretsBoot isn't an empty secrets")
let rDoc = rootSigned(signedR.payload)
let kernelOpen = kernelSide(["-open", rootPub], json(rDoc))
check(kernelOpen.0 == 0, "the kernel's open_roster takes the app's payload and the root key's DER signature")
check(kernelSide(["-open", otherPub], json(rDoc)).0 != 0, "…not checked against another root key")
check(call("/roster", ["roster": ["payload": rDoc.payload, "sig": rDoc.sig]]).0 == 200, "secrets takes the root key's roster naming its derived keys")
check(call("/roster", ["roster": ["payload": bootPayload, "sig": rootSigned(bootPayload).sig]]).0 == 403, "…not one naming its boot keys")
let byOther = rootSigned(signedR.payload, by: other)
check(call("/roster", ["roster": ["payload": byOther.payload, "sig": byOther.sig]]).0 == 403, "…nor one another key signed")
check(call(spawner, "/roster", ["roster": ["payload": rDoc.payload, "sig": rDoc.sig]]).0 == 200, "the spawner takes it too")
let held = try? KernelRoster.signed(doc(call("/roster").1), rootKey: rootPub)
check(held == signedR, "the roster secrets holds checks against the root key and reads as signed")
check(throwsErr { _ = try KernelRoster.signed(rDoc, rootKey: otherPub) }, "…not against another root key")
check((try? KernelSetup.check(id1, KernelSetup.Anchors(roster: held)))?.keys == derived, "secrets' identity checks against the root key's roster")
check(c1.map { MasterKey.same($0.state.master, master.publicKey) && $0.state.phone == phone && $0.state.root == rootPub } ?? false, "its state names the master, the phone and the root key")
check(call("/claim", try! KernelSetup.claim(secrets: derived, phone: phone, root: rootPub, master: master, bundle: bundle, identity: derived)).0 == 409, "a second claim is refused")

// ---- the keys statement and the split-key unlock ----
struct KS: Decodable { let kind: String; let phone: String; let root: String }
let ks = try? CoreCrypto.decode(doc(call("/keys", [String: String]()).1), by: derived.signingKey, as: KS.self, what: "keys")
check(ks?.phone == phone.signingKey && ks?.root == rootPub, "the keys statement names the phone's and the root key")
let begin = doc(call("/unlock/begin", ["store": "default"]).1)
struct UB: Decodable { let pending: String; let t: String; let keys: [K] ; struct K: Decodable { let key: String; let e: String } }
let ub = try! CoreCrypto.decode(begin, by: derived.signingKey, as: UB.self, what: "unlock begin")
var shares: [String: [String: String]] = [:]
for k in ub.keys {
  let pub = try! P256.KeyAgreement.PublicKey(x963Representation: Data(base64Encoded: k.e)!)
  let x = try! phoneAgree.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
  shares[k.key] = try! CoreCrypto.sealShare(x, to: ub.t)
}
check(call("/unlock/finish", ["pending": ub.pending, "shares": shares]).0 == 200, "the phone's shares unlock a store wrapped by the app")

// ---- the certs the phone signs ----
let s = try? KernelChecks.source(payload: vectors["source"]!, session: "s1")
check(s?.stores == ["default", "tunnel"] && s?.harness == "claude" && s?.permissionMode == "auto" && s?.config["label"]?.string == "x" && s?.snapshot == nil,
      "a new source as the kernel makes it reads as its stores, harness, mode and settings")
check((try? KernelChecks.source(payload: vectors["restore"]!, session: "s1"))?.snapshot?.count == 64, "a restore's source names the snapshot hash")
check(throwsErr { _ = try KernelChecks.source(payload: vectors["source"]!, session: "s2") }, "…not for another session")
check(throwsErr { _ = try KernelChecks.source(payload: vectors["shell"]!, session: "s1") }, "…not a source that allows a shell")
check(throwsErr { _ = try KernelChecks.source(payload: vectors["otherSession"]!, session: "s1") }, "…not one whose conditions name another session")
check(throwsErr { _ = try KernelChecks.source(payload: vectors["otherImage"]!, session: "s1") }, "…not another repo's image")
check(throwsErr { _ = try KernelChecks.source(payload: vectors["addSecond"]!, session: "s1") }, "…not a cert onto a machine")
let a = try? KernelChecks.add(first: vectors["addFirst"]!, second: vectors["addSecond"]!, session: "s1", store: "extra")
check(a?.machine == "0123456789abcd", "an add-store's two certs read as the store onto the running machine")
check((try? KernelChecks.add(first: vectors["addFirst"]!, second: vectors["addSecondAWS"]!, session: "s1", store: "extra"))?.machine == "i-0123456789abcdef0",
      "…onto an AWS machine")
check((try? KernelChecks.add(first: vectors["addFirst"]!, second: vectors["addSecondFabric"]!, session: "s1", store: "extra"))?.machine == "x01a1f84c119b7406bf3daf4fb7f0cba9",
      "…onto a fabric machine (2026-11-20: refused before)")
// the app's machine objects are rust/doc's machineRE, every runner of it
for (o, want) in [("fly-0123456789abcd", true), ("aws-i-0123456789abcdef0", true), ("fabric-x01a1f84c119b7406bf3daf4fb7f0cba9", true),
                  ("fabric-01a1f84c119b7406bf3daf4fb7f0cba9", false), ("fabric-x01a1f84c", false), ("aws-0123456789abcd", false), ("x01a1f84c119b7406bf3daf4fb7f0cba9", false)] {
  check(KernelChecks.isMachine(o) == want, "machine object \(o): \(want)")
}
check(throwsErr { _ = try KernelChecks.add(first: vectors["addFirst"]!, second: vectors["addSecond"]!, session: "s1", store: "other") }, "…not for another store")
check(throwsErr { _ = try KernelChecks.add(first: vectors["source"]!, second: vectors["addSecond"]!, session: "s1", store: "extra") }, "…not when the second cert leaves another source")

// ---- the spawner's identity against the root key's roster ----
let spk = try? KernelSetup.component(spDoc, role: "spawner", roster: signedR)
check(spk != nil, "the spawner's identity is the root key's roster's")
let foreign = KernelRoster.Roster(copy: "blue", members: [KernelRoster.Member(role: "spawner", signingKey: derived.signingKey, agreementKey: derived.agreementKey)])
check(throwsErr { _ = try KernelSetup.component(spDoc, role: "spawner", roster: foreign) }, "…not against a roster naming other keys")
if let spk {
  let creds = try! JSONSerialization.data(withJSONObject: ["AWS_ACCESS_KEY_ID": "AKIATEST", "AWS_SECRET_ACCESS_KEY": "secret-test"])
  let sealed = try! CoreCrypto.seal(creds, to: spk.agreementKey, info: "jarvis4/aws-credentials")
  let (code, body) = call(spawner, "/aws-credentials", ["sealed": sealed])
  check(code == 200 && String(decoding: body, as: UTF8.self).contains("aws-key-set"), "the spawner opens the AWS credentials the app sealed to it")
}

// ---- a key a restore removed (rust/router/src/storeversions.rs): its delete marker carries secrets' receipt, which a Recover
// checks against the secrets the kit derives ----
let (rmCode, rmBody) = call("/stores/write-key", ["store": "default", "key": "B", "delete": true, "writer": "replay"])
check(rmCode == 200, "secrets removes a key for a restore (writer replay)")
let rm = doc(rmBody)
func marker(_ receipt: SignedDoc, key: String = "B") -> CoreSetup.BackupObject {
  let body: [String: Any] = ["kind": "key-backup", "store": "default", "key": key, "deleted": true, "sealed": NSNull(), "backupSha256": "", "e": "",
                             "dataSha256": "", "writer": ["by": "replay", "receipt": ["payload": receipt.payload, "sig": receipt.sig]], "at": "2026-10-24T12:00:00Z"]
  return try! JSONDecoder().decode(CoreSetup.BackupObject.self, from: JSONSerialization.data(withJSONObject: [
    "key": "keys/default/\(key).json", "body": String(decoding: try! JSONSerialization.data(withJSONObject: body), as: UTF8.self)]))
}
check(!throwsErr { _ = try CoreSetup.checkKeyBackup(marker(rm), setupKey: setupPub, boxKey: nil, secretsKey: derived.signingKey) },
      "the removal's delete marker checks against the kit's secrets")
check(throwsErr { _ = try CoreSetup.checkKeyBackup(marker(rm), setupKey: setupPub, boxKey: nil, secretsKey: otherPub) }, "…not against another secrets")
check(throwsErr { _ = try CoreSetup.checkKeyBackup(marker(rm), setupKey: setupPub, boxKey: nil) }, "…nor with no secrets to check it with")
check(throwsErr { _ = try CoreSetup.checkKeyBackup(marker(rm, key: "A"), setupKey: setupPub, boxKey: nil, secretsKey: derived.signingKey) }, "…nor as another key's removal")

// ---- a key the setup session wrote through the kernel: its backup names the kernel's secrets as its core (no boxSig);
// the setup key's signature is what counts ----
let secretsIdent = try! JSONSerialization.jsonObject(with: call("/identity").1)
let setupText = Data(Checks.writerText(store: "default", key: "C", e: "", dataSha256: "", backupSha256: "").utf8)
let setupWrite: [String: Any] = ["kind": "key-backup", "store": "default", "key": "C", "deleted": true, "sealed": NSNull(), "backupSha256": "", "e": "",
                                 "dataSha256": "", "core": secretsIdent, "at": "2026-10-24T12:00:00Z",
                                 "writer": ["by": "setup", "sig": try! setup.signature(for: setupText).derRepresentation.base64EncodedString()]]
let setupObj = try! JSONDecoder().decode(CoreSetup.BackupObject.self, from: JSONSerialization.data(withJSONObject: [
  "key": "keys/default/C.json", "body": String(decoding: try! JSONSerialization.data(withJSONObject: setupWrite), as: UTF8.self)]))
check(!throwsErr { _ = try CoreSetup.checkKeyBackup(setupObj, setupKey: setupPub, boxKey: nil, secretsKey: derived.signingKey) },
      "a setup write whose backup names the kernel's secrets checks against the setup key")
check(throwsErr { _ = try CoreSetup.checkKeyBackup(setupObj, setupKey: otherPub, boxKey: nil, secretsKey: derived.signingKey) }, "…not against another setup key")

print(failures == 0 ? "all kernel checks passed" : "\(failures) kernel check(s) FAILED")
exit(failures == 0 ? 0 : 1)

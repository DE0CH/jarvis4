// Machines tab: AWS EC2 session instances (api/machines, rust/router/src/machines.rs), Hetzner runners
// (rust/router/src/runners.rs), and a link to the fabric's operator page (rust/router/src/fabricops.rs).
import { api, ago, REGION, sessionTitle, type Machine, type Runner, type RunnersView } from "../lib/api";
import { useStore, getStore, ask, exclusive, pend, failed, setTab, loadMachines, toast } from "../lib/store";
import { Card, Flex, Heading, Lbl, Muted, P, Pill, Row, Rows, Spinner } from "../ui/kit";
import { PButton } from "../ui/bits";
import { Cards } from "../ui/cards";

const stateKind = (s: string) => (s === "started" ? "ok" : s === "starting" || s === "created" || s === "replacing" ? "wait" : s === "failed" ? "bad" : "dim");
const createdText = (c: string) => (c ? ago(c) + " · " + new Date(c).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "Unknown");
const regionText = (r: string) => (REGION[r] ? `${REGION[r]} (${r})` : r);

// reload until the list satisfies pred: two-phase, the card goes only when EC2 no longer lists it
async function settleMachines(pred: (l: Machine[]) => boolean, maxMs = 30000) {
  const until = Date.now() + maxMs;
  for (;;) { await loadMachines(); if (pred(getStore().machines.items) || Date.now() > until) return; await new Promise((r) => setTimeout(r, 1500)); }
}

function destroyOrphan(m: Machine) {
  return exclusive("machine:" + m.id, async () => {
    const ok = await ask({ title: "Destroy instance?", danger: true, action: "Destroy instance",
      rows: [{ label: "Instance", value: m.id }, { label: "Session", value: "None" }],
      detail: "The EC2 instance and its disk go; nothing is archived." });
    if (!ok) return;
    pend("machine:" + m.id, "Destroying…");
    try {
      await api("POST", "api/machines/" + encodeURIComponent(m.id) + "/destroy");
      await settleMachines((l) => !l.some((x) => x.id === m.id));
      if (getStore().machines.items.some((x) => x.id === m.id)) toast("AWS still lists the instance — it may take a moment to terminate.", "info");
    } catch (e: any) { failed(e, "Could not destroy: "); }
    finally { pend("machine:" + m.id, null); }
  });
}

function MachineCard({ m }: { m: Machine }) {
  const sessions = useStore((s) => s.state.sessions), pending = useStore((s) => s.pending);
  const s = m.sessionId ? (sessions || []).find((x) => x.id === m.sessionId) : null;
  return (
    <Card id={"machine-" + m.id} dim={pending.has("machine:" + m.id)} data={{ machine: m.id, orphan: !m.sessionId ? "1" : "0", attention: m.attention ? "1" : "0" }}>
      <Flex justify="space-between" align="flex-start" gap={2} mb={1}>
        <Heading size={3} style={{ flex: 1 }}>{m.id}</Heading>
        <Pill kind={stateKind(m.state)}>{m.state || "unknown"}</Pill>
      </Flex>
      {!!m.attention && <P size={2} mb={1} color="amber" weight="medium" id={"machine-attention-" + m.id}>{m.attention}</P>}
      <Rows>
        {m.sessionId
          ? <Row label={m.current ? "Session" : "Earlier machine of"}><P size={2} color="blue" onPress={() => setTab("sessions")} id={"machine-session-" + m.id} data={{ sessionLink: m.sessionId }}>{(s ? sessionTitle(s) : m.sessionId) + " ›"}</P></Row>
          : <Row label="Session" id={"machine-nosession-" + m.id}>None</Row>}
        {!!m.region && <Row label="Region">{regionText(m.region)}</Row>}
        {!!(m.size || m.guest) && <Row label="Size">{[m.size, m.guest].filter(Boolean).join(" · ")}</Row>}
        <Row label="Created">{createdText(m.created)}</Row>
        {!m.sessionId && !!m.noDestroy && <Row label="No destroy" id={"machine-nodestroy-" + m.id}>{m.noDestroy}</Row>}
      </Rows>
      {!m.sessionId && !m.noDestroy && (
        <Flex gap={2} pt={3} style={{ marginTop: "auto" }}>
          <PButton pkey={"machine:" + m.id} color="red" variant="soft" onPress={() => destroyOrphan(m)} label="Destroy" />
        </Flex>
      )}
    </Card>
  );
}

function deleteRunner(x: Runner) {
  return exclusive("runner:" + x.id, async () => {
    const ok = await ask({ title: "Delete runner?", danger: true, action: "Delete runner",
      rows: [{ label: "Runner", value: x.name }, { label: "Session", value: x.sessionId || "None" }, { label: "Why", value: x.attention || "" }],
      detail: "The server and its disk go; nothing is kept." });
    if (!ok) return;
    pend("runner:" + x.id, "Deleting…");
    try {
      await api("POST", "api/runners/" + x.id + "/delete");
      await loadMachines();
    } catch (e: any) { failed(e, "Could not delete: "); }
    finally { pend("runner:" + x.id, null); }
  });
}

function RunnerCard({ x }: { x: Runner }) {
  const sessions = useStore((s) => s.state.sessions), pending = useStore((s) => s.pending);
  const s = x.sessionId ? (sessions || []).find((y) => y.id === x.sessionId) : null;
  const labels = Object.entries(x.labels || {}).map(([k, v]) => (v ? `${k}=${v}` : k));
  return (
    <Card id={"runner-" + x.id} dim={pending.has("runner:" + x.id)} data={{ runner: String(x.id), runnerSession: x.sessionId, attention: x.attention ? "1" : "0" }}>
      <Flex justify="space-between" align="flex-start" gap={2} mb={1}>
        <Heading size={3} style={{ flex: 1 }}>{x.name}</Heading>
        <Pill kind={x.status === "running" ? "ok" : x.status === "off" ? "dim" : "wait"}>{x.status || "unknown"}</Pill>
      </Flex>
      {!!x.attention && <P size={2} mb={1} color="amber" weight="medium" id={"runner-attention-" + x.id}>{x.attention}</P>}
      <Rows>
        {s
          ? <Row label="Session"><P size={2} color="blue" onPress={() => setTab("sessions")} id={"runner-session-" + x.id} data={{ sessionLink: x.sessionId }}>{sessionTitle(s) + " ›"}</P></Row>
          : <Row label="Session" id={"runner-nosession-" + x.id}>{x.sessionId || "None"}</Row>}
        {!!s && <Row label="Session is">{x.sessionState || s.state}</Row>}
        <Row label="Size">{[x.type, x.guest].filter(Boolean).join(" · ")}</Row>
        {!!x.monthly && <Row label="Cost">{x.monthly}</Row>}
        {!!x.location && <Row label="Location">{x.location}</Row>}
        <Row label="Created">{createdText(x.created)}</Row>
        {!!x.ipv6 && <Row label="Address" mono selectable>{x.ipv6}</Row>}
        {labels.length > 0 && <Row label="Labels">{labels.join(", ")}</Row>}
      </Rows>
      {!!x.deletable && (
        <Flex gap={2} pt={3} style={{ marginTop: "auto" }}>
          <PButton pkey={"runner:" + x.id} color="red" variant="soft" onPress={() => deleteRunner(x)} label="Delete" />
        </Flex>)}
    </Card>
  );
}

function RunnersSection({ rv }: { rv: RunnersView }) {
  return (
    <Flex dir="column" mt={6} data={{ runnersProject: rv.project }}>
      <Lbl mt={0}>{"Hetzner project " + rv.project}</Lbl>
      <Rows>
        <Row label="Runners" id="runners-total">{String(rv.runners.length)}</Row>
        <Row label="Stand out" id="runners-attention">{rv.attention > 0 ? <Pill kind="wait">{String(rv.attention)}</Pill> : <Pill kind="ok">none</Pill>}</Row>
      </Rows>
      <Muted mt={1}>A runner goes with its session: on Destroy, and on a pause with no wakeup or cron armed.</Muted>
      {!!rv.error && <P size={2} color="red">{"Could not list the runners: " + rv.error}</P>}
      {rv.runners.length > 0 && <Cards mt={8}>{rv.runners.map((x) => <RunnerCard key={x.id} x={x} />)}</Cards>}
    </Flex>
  );
}

// the fabric's hosts, sandboxes and scaler: its hermit's own operator page, as YYC AI's admins see theirs
// (rust/router/src/fabricops.rs; Deyao, 2026-11-20), opened in a tab of its own
function FabricSection() {
  return (
    <Flex dir="column" mt={6} data={{ fabricOps: "1" }}>
      <Lbl mt={0}>The fabric (AWS eu-central-1)</Lbl>
      <Rows>
        <Row label="Hosts, sandboxes, scaler" id="fabric-ops"><a href="/api/fabric/ops/" target="_blank" rel="noopener">Open the fabric's operator page</a></Row>
      </Rows>
      <Muted mt={1}>The fabric hermit's own page (status, hosts and their slots, live and frozen sandboxes, the scaler, errors). Its cost is under Settings, Spend.</Muted>
    </Flex>
  );
}

export function Machines() {
  const ms = useStore((s) => s.machines), meta = useStore((s) => s.machinesMeta), rv = useStore((s) => s.hzRunners);
  if (!ms.loaded) return ms.err ? <P size={2} color="red">{"Could not list machines: " + ms.err}</P> : <Flex gap={2} align="center"><Spinner /><Muted>Loading…</Muted></Flex>;
  return (
    <>
      <Rows id="machines-summary">
        <Row label="AWS instances" id="machines-total">{String(ms.items.length)}</Row>
        {!!rv && <Row label="Runners">{String(rv.runners.length)}</Row>}
        <Row label="Stand out" id="machines-attention" data={{ machinesAttention: String(meta.attention) }}>{meta.attention > 0 ? <Pill kind="wait">{String(meta.attention)}</Pill> : <Pill kind="ok">none</Pill>}</Row>
      </Rows>
      <Muted mt={2}>Destroy: AWS instances with no session only. Delete: runners with no session at work only.</Muted>
      {!!meta.configError && <P size={2} color="red" mt={2}>{meta.configError}</P>}
      {!!ms.err && <P size={2} color="red" mt={2}>{"Could not refresh: " + ms.err}</P>}
      {ms.items.length > 0 && (
        <Flex dir="column" mt={6}>
          <Lbl mt={0}>AWS EC2 instances</Lbl>
          <Cards mt={8}>{ms.items.map((m) => <MachineCard key={m.id} m={m} />)}</Cards>
        </Flex>
      )}
      {!!rv && <RunnersSection rv={rv} />}
      <FabricSection />
    </>
  );
}

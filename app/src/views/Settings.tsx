// Settings: Gemini quota usage (Google AI Ultra / Antigravity), the repos and their deploy
// keys (Repos.tsx), the spend (Fly + AWS, one pool) against the cap, and whether Jarvis 4 runs, with
// the way into the shell's Reset or recover page (the app only).
import { useEffect, useRef, useState } from "react";
import { fromNow, loadGeminiUsage, money, usd, type GeminiUsage } from "../lib/api";
import { useStore, pend } from "../lib/store";
import { PButton } from "../ui/bits";
import { hasShell, requestSecure } from "../lib/shell";
import { Badge, Box, Button, Card, Flex, Heading, Muted, P, Pill, Progress, Row, Rows } from "../ui/kit";
import { Cards } from "../ui/cards";
import { ReposCard } from "./Repos";
import { PairedAppsCard } from "./PairedApps";

// Google AI Ultra / Antigravity Gemini quota (GET api/gemini/usage; rust/router/src/geminiusage.rs)
function GeminiUsageCard() {
  const [u, setU] = useState<GeminiUsage | null>(null), [err, setErr] = useState<string | null>(null);
  const seq = useRef(0);
  const key = "gemini-usage";
  async function load(force: boolean) {
    const n = ++seq.current;
    if (force) pend(key, "Refreshing…");
    try {
      const r = await loadGeminiUsage(force);
      if (n === seq.current) { setU(r); setErr(null); }
    } catch (e: any) {
      if (n === seq.current) setErr(e.message);
    }
    if (force) pend(key, null);
  }
  useEffect(() => { load(false); }, []);
  return (
    <Card data={{ settings: "gemini" }}>
      <Flex justify="space-between" align="center" gap={2} wrap>
        <Heading size={3}>Gemini usage</Heading>
        {!!u?.tier && <Pill kind="info">{u.tier}</Pill>}
      </Flex>
      {!u && !err ? <Muted mt={2}>Loading…</Muted>
        : !u ? <P size={2} color="red" mt={2}>{err}</P>
        : !u.connected ? <Muted mt={2}>Not connected yet. Start an Aviary or Antigravity session to sync your Google AI Ultra login.</Muted>
        : <>
          <Rows mt={2} id="gemini-usage-rows">
            {!!u.email && <Row label="Account">{u.email}</Row>}
          </Rows>
          {u.windows.length === 0 && !u.error && <Muted mt={2}>No Gemini quota windows reported.</Muted>}
          {u.windows.map((w) => {
            const used = Math.max(0, Math.min(100, Math.round(w.percent)));
            const color = used >= 90 ? "red" : used >= 75 ? "amber" : "green";
            return (
              <Box key={w.id} mt={2}>
                <Flex justify="space-between" align="baseline" gap={2}>
                  <P size={2} style={{ flex: 1 }}>{w.label}</P>
                  <P size={2} color={color} weight="bold">{w.usedPercent.toFixed(1)}% used</P>
                </Flex>
                <Progress value={used} color={color} mt={1} />
                {!!w.resetsAt && <Muted>Resets {fromNow(w.resetsAt)}</Muted>}
              </Box>
            );
          })}
          <Rows mt={2} id="gemini-usage-meta">
            {!!u.fetchedAt && <Row label="Fetched">{u.stale ? <><P size={2}>{fromNow(u.fetchedAt)}</P><Badge color="amber">last good reading</Badge></> : fromNow(u.fetchedAt)}</Row>}
            {!!u.error && <Row label={u.stale ? "Refresh failed" : "Error"} color="red">{u.error}</Row>}
          </Rows>
          {!!u.credits?.connected && (
            <Box mt={3}>
              <Flex justify="space-between" align="baseline" gap={2}>
                <Heading size={4}>Gemini API credits</Heading>
                <P size={2} weight="bold" color={u.credits.usable > 0 ? "green" : "amber"}>{money(u.credits.usable, u.credits.currency)}</P>
              </Flex>
              <Rows mt={1} id="gemini-credits-rows">
                {(u.credits.grants || []).map((g) => (
                  <Row key={g.id} label={g.displayName || g.id}>
                    <P size={2}>{money(g.remaining, g.currency || u.credits!.currency)} of {money(g.original, g.currency || u.credits!.currency)}</P>
                    {g.state !== "available" && <Badge color="gray">{g.state}</Badge>}
                  </Row>
                ))}
                {!!u.credits.billingAccount && <Row label="Billing account">{u.credits.billingAccount.replace("billingAccounts/", "")}</Row>}
              </Rows>
              {!!u.credits.stale && <Muted>Last good reading</Muted>}
              {!!u.credits.error && <P size={2} color="red" mt={1}>{u.credits.error}</P>}
            </Box>
          )}
          {u.credits && !u.credits.connected && <Muted mt={2}>Gemini API credits are not connected yet. Push the Google web session from a session that has signed in to AI Studio.</Muted>}
        </>}
      <Flex mt={3}><PButton pkey={key} variant="soft" color="gray" size={1} onPress={() => load(true)} label="Refresh usage" id="gemini-usage-refresh" /></Flex>
    </Card>
  );
}

function SpendCard() {
  const b = useStore((s) => s.state.budget);
  const pct = b && b.capUsd ? Math.min(100, Math.round((b.spentUsd / b.capUsd) * 100)) : 0;
  return (
    <Card data={{ settings: "spend" }}>
      <Heading size={3} mb={1}>Spend · AWS</Heading>
      {!b ? <Rows><Row label="Reading">None yet</Row></Rows>
        : <>
          <Flex justify="space-between" align="baseline" gap={2} mt={1}>
            <P size={2} weight="medium" style={{ flex: 1 }} id="budget-spent">{usd(b.spentUsd)}</P>
            <P size={2} weight="bold" color={b.capped ? "red" : b.warned ? "amber" : "green"}>{pct}%</P>
          </Flex>
          <Progress value={pct} color={b.capped ? "red" : b.warned ? "amber" : "green"} mt={1} />
          <Rows mt={2} id="budget-rows">
            <Row label="Month">{b.month}</Row>
            <Row label="Cap" id="budget-cap">{usd(b.capUsd)}</Row>
            <Row label="DM at">{usd(b.warnUsd)}</Row>
            <Row label="Rate">{usd(b.ratePerHour) + " / h"}</Row>
            <Row label="At this rate">{usd(b.perMonth) + " / month"}</Row>
            <Row label="Running">{String(b.running)}</Row>
            {b.capped && !!b.cappedAt && <Row label="Capped" color="red">{new Date(b.cappedAt).toLocaleString()}</Row>}
            {!!b.sampledAt && <Row label="Sampled">{new Date(b.sampledAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</Row>}
          </Rows>
          <Heading size={2} mt={3} mb={1}>AWS</Heading>
          {!b.aws ? <Rows><Row label="Reading">Not in the budget (the router has no AWS key)</Row></Rows>
            : <Rows id="budget-aws">
              <Row label="Spent">{usd(b.aws.spentUsd)}</Row>
              <Row label="Estimate">{usd(b.aws.estimateUsd)}</Row>
              <Row label="Billed (Cost Explorer)" color={b.aws.billedError ? "red" : undefined}>{b.aws.billedError || (usd(b.aws.billedUsd) + (b.aws.billedAt ? " · " + new Date(b.aws.billedAt).toLocaleString() : ""))}</Row>
              <Row label="Rate">{usd(b.aws.perMonth) + " / month"}</Row>
              <Row label="Running">{String(b.aws.running)}</Row>
              <Row label="Volumes">{`${b.aws.volumes} · ${b.aws.volumeGb} GB`}</Row>
              <Row label="Snapshots">{`${b.aws.snapshots} · ${b.aws.snapshotGb} GB`}</Row>
              <Row label="Public IPv4">{String(b.aws.publicIpv4)}</Row>
              {!!b.aws.bucketGb && <Row label="Buckets">{`${b.aws.bucketGb} GB`}</Row>}
              {!!b.aws.fabric && <Row label="Of which the fabric">{`${usd(b.aws.fabric.estimateUsd)} this month · ${usd(b.aws.fabric.perMonth)} / month now · ${b.aws.fabric.hosts} host${b.aws.fabric.hosts === 1 ? "" : "s"} (${b.aws.fabric.region})`}</Row>}
              {!!b.aws.owned?.length && <Row label="Owned by a job">{b.aws.owned.map((o) => `${o.name || o.id} (${o.type}, ${o.region}, ${o.state}): ${o.owner}`).join("; ")}</Row>}
              {!!b.aws.other?.length && <Row label="No owner" color="amber">{b.aws.other.map((o) => `${o.name || o.id} (${o.type}, ${o.region}, ${o.state}${o.owner ? ", " + o.owner : ""})`).join("; ")}</Row>}
              {!!b.aws.account && <Row label="Account">{b.aws.account}</Row>}
              {!!b.aws.error && <Row label="Error" color="red">{b.aws.error}</Row>}
            </Rows>}
        </>}
      <Muted mt={2}>At the cap, every running session is paused. Estimates from published prices, not the invoices; AWS counts the larger of the estimate and its own billed figure.</Muted>
    </Card>
  );
}

export function Settings() {
  const core = useStore((s) => s.state.core), k = useStore((s) => s.state.kernel);
  return (
    <Cards>
      <GeminiUsageCard />
      <ReposCard />
      <SpendCard />
      <PairedAppsCard />
      <Card data={{ settings: "setup" }}>
        <Heading size={3} mb={1}>Jarvis 4</Heading>
        <Rows>{k
          ? <Row label="Kernel" id="settings-kernel-health">{!k.checked ? <Pill kind="wait">checking…</Pill> : k.healthy ? <Pill kind="ok">healthy</Pill> : <Pill kind="bad">{k.problems?.[0] ?? "not healthy"}</Pill>}</Row>
          : <Row label="Core" id="core-status">{core.up ? <Pill kind="ok">running</Pill> : <Pill kind="bad">not answering</Pill>}</Row>}</Rows>
        {hasShell && !core.none && <>
          <Flex mt={3}><Button id="open-setup" variant="soft" onPress={() => requestSecure("setup", {})}>Reset or recover…</Button></Flex>
        </>}
      </Card>
    </Cards>
  );
}

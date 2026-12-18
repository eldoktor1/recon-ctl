import { useEffect, useState } from "react";
import { useFetch } from "../hooks";
import { api } from "../api";
import { Panel, Badge, Empty, Spinner } from "./ui";
import { Btn, useToast } from "./controls";
import { fmtAgo } from "../format";

// A/B swaps (v4 build items 2 + 3): browse as A in the debug Brave's normal window and as B in a
// private window; tools/swap_agent.mjs ships the traffic, this ranks what to swap, and one click
// replays A's request inside B's browser context. Server: ui/backend/swap.py.

interface Ref { where: string; name: string; value: string; kind: string }
interface Cand {
  cid: string; flow: string; method: string; url: string; host: string; template: string; ids: Ref[];
  status: number; ct: string; size: number; ts: number; new: boolean; score: number; b_baseline: boolean;
  shared_ids: string[]; last_swap: { verdict: string; job: string; ts: number } | null; sibling_of: string | null;
}
interface SwapRec {
  job: string; ts: number; url: string; method: string; verdict: string; why: string[]; auto?: boolean; finding?: number | null;
  a_status: number; a_size: number; b_status: number; b_size: number; b_body: string; b_error?: string;
  a?: { resp_body: string; status: number; resp_ct: string } | null;
}
interface Acct { role: string; label: string; email: string; username: string; url: string; has_password: boolean }
interface Ctx { id: string; role: string; private: boolean | null; tabs: string[]; flows: number }
interface Summary {
  capture: boolean; active: boolean; patterns: string[]; flows: number; roles_by?: string;
  autoswap: boolean; auto_allowed: boolean; auto_why: string;
  agent: { live: boolean; seen: number | null; mullvad: boolean | null; cdp: boolean | null;
    login: Record<string, { status?: string; detail?: string; session?: string; ts?: number }> };
  contexts: Ctx[]; accounts: Acct[]; sessions: Record<string, string[]>;
  candidates: Cand[]; swaps: SwapRec[]; pending: { id: string; type: string; state: string; url?: string }[];
}

const VERDICT: Record<string, { label: string; color: string }> = {
  "B-got-A-data": { label: "B got A's data", color: "var(--color-bad)" },
  differs: { label: "differs, look", color: "var(--color-warn)" },
  "same-as-B-own": { label: "B's own data", color: "var(--color-good)" },
  "same-for-everyone": { label: "public / shared", color: "var(--color-ink-faint)" },
  blocked: { label: "blocked", color: "var(--color-good)" },
  error: { label: "error", color: "var(--color-ink-faint)" },
};

export function SwapTab({ wsKey }: { wsKey: string }) {
  const base = `/api/swap/${encodeURIComponent(wsKey)}`;
  const { data, loading, refetch } = useFetch<Summary>(base, [wsKey]);
  const toast = useToast();
  const [open, setOpen] = useState<string | null>(null);
  const [showAccts, setShowAccts] = useState(false);
  useEffect(() => { const t = setInterval(() => refetch(), 3000); return () => clearInterval(t); }, [refetch]);

  const act = async (action: string, body: any, okMsg?: string) => {
    try { const r = await api.action<any>(`${base}/${action}`, body); if (okMsg) toast("ok", okMsg); refetch(); return r; }
    catch (e: any) { toast("err", e.message); return null; }
  };

  if (loading && !data) return <Spinner />;
  if (!data) return <Empty>swap co-pilot unavailable</Empty>;
  const a = data.agent;
  const roleCtx = (r: string) => data.contexts.find((c) => c.role === r);
  const hits = data.swaps.filter((s) => s.verdict === "B-got-A-data").length;

  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-4">
      <Panel>
        <div className="flex flex-wrap items-center gap-3 p-3 text-xs">
          <Btn size="sm" variant={data.capture ? "danger" : "primary"}
            onClick={() => act("capture", { on: !data.capture }, data.capture ? "capture stopped" : "capturing this program")}>
            {data.capture ? "■ stop capture" : "▶ start capture"}
          </Btn>
          <span title={data.auto_why}>
            <Btn size="sm" disabled={!data.auto_allowed}
              onClick={() => act("autoswap", { on: !data.autoswap }, data.autoswap ? "auto-swap off" : "auto-swap on: new candidates are swapped as B on their own")}>
              {data.autoswap ? "■ auto-swap on" : "auto-swap off"}
            </Btn>
          </span>
          <span className="flex items-center gap-1.5">
            <span className={`h-2 w-2 rounded-full ${a.live ? "bg-[var(--color-good)]" : "bg-[var(--color-bad)]"}`} />
            agent {a.live ? (a.cdp ? "connected to Brave" : "up, Brave not found") : "not running"}
          </span>
          {a.live && <Badge color={a.mullvad ? "var(--color-good)" : "var(--color-bad)"}>{a.mullvad ? "Mullvad" : a.mullvad === false ? "NOT on Mullvad" : "exit unknown"}</Badge>}
          <span className="text-[var(--color-ink-faint)]">{data.flows} flows · {data.candidates.length} candidates · {hits} hit(s)</span>
          <span className="ml-auto" />
          <Btn size="sm" onClick={() => setShowAccts((v) => !v)}>test accounts</Btn>
        </div>
        {!data.auto_allowed && (
          <div className="border-t border-[var(--color-border)] px-3 py-1.5 text-[11px] text-[var(--color-ink-faint)]">auto-swap: {data.auto_why}</div>
        )}
        {!a.live && (
          <div className="border-t border-[var(--color-border)] px-3 py-2 text-[11px] text-[var(--color-ink-dim)]">
            Start the debug Brave with your script, then on Windows run:{" "}
            <code className="mono">node \\wsl.localhost\kali-linux\home\d0k\recon-ctl\tools\swap_agent.mjs</code>
          </div>
        )}
        <div className="grid grid-cols-1 gap-2 border-t border-[var(--color-border)] p-3 md:grid-cols-2">
          {["A", "B"].map((r) => {
            const c = roleCtx(r);
            const lg = a.login?.[r];
            const acct = data.accounts.find((x) => x.role === r);
            return (
              <div key={r} className="rounded border border-[var(--color-border)] p-2 text-[11px]">
                <div className="flex items-center gap-2">
                  <span className="mono text-sm text-[var(--color-accent)]">{r}</span>
                  <span className="text-[var(--color-ink-dim)]">{acct?.email || acct?.username || "no account saved"}</span>
                  <span className="ml-auto" />
                  {lg?.session && <Badge color={lg.session === "ok" ? "var(--color-good)" : "var(--color-bad)"}>session {lg.session}</Badge>}
                  {acct?.has_password && <Btn size="sm" onClick={() => act("login", { role: r }, `logging ${r} in`)}>log in</Btn>}
                </div>
                <div className="mt-1 text-[var(--color-ink-faint)]">
                  {c ? `browser context …${c.id.slice(-6)} (${c.private ? "private" : "normal"}), ${c.flows} flows, tabs: ${c.tabs.slice(0, 3).join(", ") || "none"}`
                    : "no browser context marked yet: browse as this account, or set it below"}
                  {data.sessions?.[r]?.length ? ` · auth headers seen for ${data.sessions[r].join(", ")}` : ""}
                </div>
                {lg?.status && <div className={`mt-1 ${lg.status === "needs-you" ? "text-[var(--color-warn)]" : lg.status === "failed" ? "text-[var(--color-bad)]" : "text-[var(--color-ink-dim)]"}`}>login: {lg.status}{lg.detail ? `, ${lg.detail}` : ""}</div>}
              </div>
            );
          })}
        </div>
        {data.contexts.filter((c) => !c.role || data.roles_by !== "operator").length > 0 && (
          <div className="flex flex-wrap gap-2 border-t border-[var(--color-border)] px-3 py-2 text-[11px] text-[var(--color-ink-dim)]">
            {data.contexts.map((c) => (
              <span key={c.id} className="flex items-center gap-1">
                …{c.id.slice(-6)} {c.private ? "private" : "normal"} ({c.tabs.length} tabs){c.role ? ` = ${c.role}` : ""}
                <button className="text-[var(--color-accent)]" onClick={() => act("role", { ctx: c.id, role: "A" })}>set A</button>
                <button className="text-[var(--color-accent)]" onClick={() => act("role", { ctx: c.id, role: "B" })}>set B</button>
              </span>
            ))}
            {data.roles_by === "identity" && <span className="text-[var(--color-ink-faint)]">(roles detected from whose email the responses carry)</span>}
          </div>
        )}
        {showAccts && <AccountsForm accounts={data.accounts} onSave={(rows) => act("accounts", { accounts: rows }, "accounts saved")} />}
      </Panel>

      {data.pending.length > 0 && (
        <div className="text-[11px] text-[var(--color-ink-faint)]">{data.pending.length} job(s) running: {data.pending.map((p) => p.type).join(", ")}</div>
      )}

      <Panel title={`Swap candidates · ${data.candidates.length}`}>
        {data.candidates.length === 0 ? (
          <Empty hint={data.capture ? "browse the app as A; requests carrying object ids show up here within seconds" : "start capture, then browse as A"}>no candidates yet</Empty>
        ) : (
          <div className="divide-y divide-[var(--color-border)]">
            {data.candidates.map((c) => {
              const v = c.last_swap && VERDICT[c.last_swap.verdict];
              return (
                <div key={c.cid} className="px-3 py-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="mono w-6 text-right text-[var(--color-ink-faint)]">{c.score}</span>
                    <span className="mono text-[var(--color-ink-dim)]">{c.method}</span>
                    <span className="mono min-w-0 flex-1 truncate" title={c.url}>{c.host}{c.template}</span>
                    {c.new && <Badge color="var(--color-accent)">new</Badge>}
                    {c.sibling_of && <Badge color="var(--color-bad)" title="shares an id with a confirmed hit">sibling</Badge>}
                    {c.b_baseline && <Badge title="B requested this endpoint for its own object: the verdict can compare">B baseline</Badge>}
                    {c.shared_ids.length > 0 && <Badge color="var(--color-ink-faint)" title="B's traffic also carries this id">id shared</Badge>}
                    {v && <button onClick={() => setOpen(open === c.last_swap!.job ? null : c.last_swap!.job)}><Badge color={v.color} filled>{v.label}</Badge></button>}
                    <Btn size="sm" variant="primary" onClick={() => act("swap", { flow: c.flow }, "replaying as B")}>swap as B</Btn>
                  </div>
                  <div className="ml-8 mt-0.5 flex flex-wrap gap-1 text-[10px] text-[var(--color-ink-faint)]">
                    {c.ids.map((i, n) => <span key={n} className="mono">{i.where}:{i.name || "seg"}={i.value.length > 24 ? i.value.slice(0, 24) + "…" : i.value} ({i.kind})</span>)}
                    <span>· A got {c.status}, {c.size} B · {fmtAgo(new Date(c.ts * 1000).toISOString())}</span>
                  </div>
                  {open && c.last_swap?.job === open && <SwapDiff base={`${base}/job/${open}`} />}
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      {data.swaps.length > 0 && (
        <Panel title={`Swap log · ${data.swaps.length}`}>
          <div className="divide-y divide-[var(--color-border)]">
            {data.swaps.map((s) => {
              const v = VERDICT[s.verdict] || { label: s.verdict, color: "var(--color-ink-dim)" };
              return (
                <div key={s.job} className="px-3 py-1.5 text-xs">
                  <button className="flex w-full items-center gap-2 text-left" onClick={() => setOpen(open === s.job ? null : s.job)}>
                    <Badge color={v.color} filled>{v.label}</Badge>
                    <span className="mono min-w-0 flex-1 truncate">{s.method} {s.url}</span>
                    {s.auto && <Badge color="var(--color-ink-faint)">auto</Badge>}
                    {s.finding ? <Badge color="var(--color-bad)" title="minted; the verify panel judges it next">finding #{s.finding}</Badge> : null}
                    <span className="mono text-[var(--color-ink-faint)]">A {s.a_status} · B {s.b_status ?? "-"}</span>
                    <span className="text-[var(--color-ink-faint)]">{fmtAgo(new Date(s.ts * 1000).toISOString())}</span>
                  </button>
                  {open === s.job && <SwapDiff base={`${base}/job/${s.job}`} />}
                </div>
              );
            })}
          </div>
        </Panel>
      )}
    </div>
  );
}

function pretty(s: string) {
  try { return JSON.stringify(JSON.parse(s), null, 1); } catch { return s; }
}

function SwapDiff({ base }: { base: string }) {
  const { data } = useFetch<SwapRec>(base, [base]);
  if (!data) return <Spinner />;
  return (
    <div className="mt-2 space-y-1">
      <div className="text-[11px] text-[var(--color-ink-dim)]">{(data.why || []).join(" · ")}{data.b_error ? ` · ${data.b_error}` : ""}</div>
      <div className="grid grid-cols-2 gap-2">
        {[["A (own request)", data.a?.status, data.a?.resp_body || ""], ["B (same request, B's session)", data.b_status, data.b_body || ""]].map(([t, st, body]) => (
          <div key={t as string} className="min-w-0">
            <div className="mb-0.5 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">{t} · {st ?? "-"} · {(body as string).length} B</div>
            <pre className="mono max-h-80 overflow-auto rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2 text-[10px] whitespace-pre-wrap break-all">{pretty((body as string).slice(0, 8000))}</pre>
          </div>
        ))}
      </div>
    </div>
  );
}

function AccountsForm({ accounts, onSave }: { accounts: Acct[]; onSave: (rows: any[]) => void }) {
  const init = (r: string) => {
    const x = accounts.find((a) => a.role === r);
    return { label: r, email: x?.email || "", username: x?.username || "", url: x?.url || "", password: "" };
  };
  const [rows, setRows] = useState([init("A"), init("B")]);
  const set = (i: number, k: string, v: string) => setRows((rs) => rs.map((r, n) => (n === i ? { ...r, [k]: v } : r)));
  return (
    <div className="space-y-2 border-t border-[var(--color-border)] p-3 text-xs">
      <div className="text-[11px] text-[var(--color-ink-dim)]">
        Your own test accounts for this program. Saved only on this machine (chmod 600, outside the repo) and used by the
        agent to log back in when a session expires. A CAPTCHA or 2FA prompt stops it and shows up here for you.
        Leave the password blank to keep the saved one.
      </div>
      {rows.map((r, i) => (
        <div key={r.label} className="grid grid-cols-[1.5rem_1fr_1fr_1fr] items-center gap-2">
          <span className="mono text-[var(--color-accent)]">{r.label}</span>
          <input className="rounded border border-[var(--color-border)] bg-transparent px-2 py-1" placeholder="email or username"
            value={r.email} onChange={(e) => set(i, "email", e.target.value)} autoComplete="off" />
          <input className="rounded border border-[var(--color-border)] bg-transparent px-2 py-1" type="password"
            placeholder={accounts.find((a) => a.role === r.label)?.has_password ? "password saved (blank keeps it)" : "password"}
            value={r.password} onChange={(e) => set(i, "password", e.target.value)} autoComplete="new-password" />
          <input className="rounded border border-[var(--color-border)] bg-transparent px-2 py-1" placeholder="login page URL"
            value={r.url} onChange={(e) => set(i, "url", e.target.value)} autoComplete="off" />
        </div>
      ))}
      <Btn size="sm" variant="primary" onClick={() => { onSave(rows); setRows((rs) => rs.map((r) => ({ ...r, password: "" }))); }}>save accounts</Btn>
    </div>
  );
}

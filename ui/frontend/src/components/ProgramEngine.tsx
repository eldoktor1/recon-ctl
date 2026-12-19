import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type WorkspaceDetail } from "../api";
import { useFetch } from "../hooks";
import { Panel, Badge, Empty, Spinner } from "./ui";
import { Btn, useToast } from "./controls";
import { AskBox, type Ask } from "./AskBox";
import { fmtAgo } from "../format";

// The program module on the v4 engine (docs/design_v4_engine.md, item 7). From a program
// workspace: run an engine task on one of its hosts or on an open follow-up, answer what the
// engine needs from you, and see WSTG coverage computed from the tests it actually ran (the
// proxy's recorded traffic per test), not from hand-set statuses. Server: ui/backend/engine_v4.py.

interface ETask {
  id: string; target: string; goal: string; status: string; richness: number | null; rounds: number;
  workers: number; note: string | null; updated_at: number; profile?: string | null; lead?: string | null;
  counts?: { intents: number; facts: number; candidates: number; asks: number };
}
interface Cov {
  wstg: string; name: string; tests: number; reqs: number; hosts: string[]; findings: number; last: number;
  titles: { task: string; intent: number; title: string }[];
}
interface View {
  tasks: ETask[]; asks: Ask[]; coverage: Cov[]; manual_requests: number;
  rules: { read: boolean; profile: string; rps: number | null; scanner_ban: boolean | null };
}

const STATUS: Record<string, string> = {
  queued: "var(--color-ink-dim)", running: "var(--color-accent)", stopping: "var(--color-warn)",
  done: "var(--color-good)", cut: "var(--color-ink-faint)", failed: "var(--color-bad)",
  "needs-you": "var(--color-warn)", stopped: "var(--color-ink-faint)",
};
const LIVE = new Set(["queued", "running", "stopping"]);
const input = "rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1.5 text-sm";

export function ProgramEngine({ ws }: { ws: WorkspaceDetail }) {
  const toast = useToast();
  const path = `/api/workspaces/${encodeURIComponent(ws.key)}/engine`;
  const v = useFetch<View>(path);
  const [form, setForm] = useState({ target: "", lead: "", goal: "" });
  const live = (v.data?.tasks ?? []).some((t) => LIVE.has(t.status));
  useEffect(() => {
    if (!live) return;
    const t = setInterval(() => v.refetch(), 5000);
    return () => clearInterval(t);
  }, [live]);

  const leads = (ws.followups || []).filter((f) => f.status === "open");
  const pickLead = (id: string) => {
    const f = leads.find((x) => x.id === id);
    const host = (f?.target || "").replace(/^https?:\/\//, "").split(/[/?#]/)[0];
    setForm({ ...form, lead: id, target: host || form.target });
  };
  const run = async () => {
    try {
      await api.action(`${path}/tasks`, form);
      toast("ok", "queued: the engine picks it up within 2 minutes");
      setForm({ target: "", lead: "", goal: "" });
      v.refetch();
    } catch (e: any) { toast("err", e.message); }
  };

  if (!v.data) return <Panel>{v.error ? <Empty>{String(v.error)}</Empty> : <Spinner />}</Panel>;
  const { tasks, asks, coverage, rules } = v.data;
  const manual = rules.profile === "manual";

  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-4">
      {asks.length > 0 && (
        <Panel title={`Needs you (${asks.length})`}>
          <div className="divide-y divide-[var(--color-border)]">
            {asks.map((a) => <AskBox key={a.id} ask={a} showTask onDone={() => v.refetch()} />)}
          </div>
        </Panel>
      )}

      <Panel title="Run a task">
        <div className="flex flex-wrap items-end gap-2 p-3">
          <label className="text-xs text-[var(--color-ink-dim)]">From a follow-up (optional)
            <select className={`mt-1 block w-72 ${input}`} value={form.lead} onChange={(e) => pickLead(e.target.value)}>
              <option value="">none: a fresh look at the host</option>
              {leads.map((f) => <option key={f.id} value={f.id}>{f.id} · {f.label.slice(0, 70)}</option>)}
            </select>
          </label>
          <label className="text-xs text-[var(--color-ink-dim)]">Host
            <input list={`hosts-${ws.key}`} className={`mono mt-1 block w-64 ${input}`} placeholder="api.example.com"
              value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value.trim() })} />
            <datalist id={`hosts-${ws.key}`}>{ws.hosts.slice(0, 200).map((h) => <option key={h.host} value={h.host} />)}</datalist>
          </label>
          <label className="min-w-[240px] flex-1 text-xs text-[var(--color-ink-dim)]">Goal (optional)
            <input className={`mt-1 block w-full ${input}`}
              placeholder={form.lead ? "default: chase the follow-up to impact or a clear negative" : "default: find a reportable bug and prove it"}
              value={form.goal} onChange={(e) => setForm({ ...form, goal: e.target.value })} />
          </label>
          <Btn variant="primary" onClick={run} disabled={!form.target}>Run task</Btn>
        </div>
        <div className="flex flex-wrap items-center gap-2 px-3 pb-3 text-[11px] text-[var(--color-ink-faint)]">
          <Badge color={manual ? "var(--color-warn)" : "var(--color-good)"}>{manual ? "manual" : "full"}</Badge>
          {manual
            ? <span>{rules.read ? "This program's rules ban scanners" : "This program's rules were not read"}: tasks run with no scanners in the sandbox, about one request a second, at most {v.data.manual_requests} requests each.</span>
            : <span>The rules allow automated tools; each host is paced to {rules.rps} req/s.</span>}
          <span>The planner reads this workspace's STRIDE model and worked WSTG rows. Workers test unauthenticated; anything needing an account comes back here.</span>
        </div>
      </Panel>

      <Panel title={`Tasks (${tasks.length})`}>
        {tasks.length === 0 ? <Empty>No engine tasks for this program yet.</Empty> : (
          <div className="divide-y divide-[var(--color-border)]">
            {tasks.map((t) => (
              <Link key={t.id} to={`/engine?task=${t.id}`} className="block px-3 py-2 hover:bg-[var(--color-panel-2)]">
                <div className="flex items-center gap-2 text-sm">
                  <span className="mono">{t.target}</span>
                  {t.lead && <Badge>{t.lead}</Badge>}
                  {t.profile === "manual" && <Badge color="var(--color-warn)">manual</Badge>}
                  <span className="ml-auto"><Badge color={STATUS[t.status]}>{t.status}</Badge></span>
                </div>
                <div className="mt-0.5 flex gap-3 text-[11px] text-[var(--color-ink-faint)]">
                  <span className="truncate">{t.goal}</span>
                  {t.richness != null && <span className="shrink-0">richness {t.richness}/10</span>}
                  <span className="shrink-0">{t.workers} tests</span>
                  {t.counts && t.counts.candidates > 0 && <span className="shrink-0" style={{ color: "var(--color-warn)" }}>{t.counts.candidates} cand.</span>}
                  <span className="ml-auto shrink-0">{fmtAgo(t.updated_at)}</span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={`Coverage from executed tests (${coverage.length} WSTG ids)`}>
        {coverage.length === 0 ? <Empty>Nothing yet. A WSTG test counts here once an engine test tagged with it sent requests the proxy recorded.</Empty> : (
          <table className="w-full text-sm">
            <thead className="text-left text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">
              <tr><th className="px-3 py-1.5">WSTG</th><th>tests</th><th>requests</th><th>hosts</th><th>findings</th><th>last</th></tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-border)]">
              {coverage.map((c) => (
                <tr key={c.wstg} title={c.titles.map((x) => x.title).join("\n")}>
                  <td className="px-3 py-1.5"><span className="mono">{c.wstg}</span> <span className="text-[var(--color-ink-dim)]">{c.name}</span></td>
                  <td>{c.tests}</td>
                  <td>{c.reqs}</td>
                  <td className="mono text-xs">{c.hosts.slice(0, 3).join(", ")}{c.hosts.length > 3 ? ` +${c.hosts.length - 3}` : ""}</td>
                  <td style={{ color: c.findings ? "var(--color-bad)" : undefined }}>{c.findings}</td>
                  <td className="text-xs text-[var(--color-ink-faint)]">{fmtAgo(c.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

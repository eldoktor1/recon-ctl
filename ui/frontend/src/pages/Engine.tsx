import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useFetch } from "../hooks";
import { Panel, Badge, Empty, Spinner } from "../components/ui";
import { Btn, useToast } from "../components/controls";
import { fmtAgo } from "../format";
import { AskBox } from "../components/AskBox";

// v4 deep-target engine (engine/v4): the planner judges how rich a target is and writes the next
// tests, workers run them in a --network none sandbox behind the strict recording proxy, and a
// candidate only becomes a finding when an oracle holds on the recorded traffic. This page queues
// tasks and shows each one's reasoning as it happens. Server: ui/backend/engine_v4.py.

interface Task {
  id: string; program: string; target: string; goal: string; mode: string; status: string;
  richness: number | null; rounds: number; workers: number; note: string | null; created_at: number; updated_at: number;
  profile?: string | null; workspace?: string | null; lead?: string | null;
  counts?: { intents: number; facts: number; candidates: number; asks: number };
}
interface Snap {
  task: Task;
  intents: { id: number; round: number; title: string; klass: string; status: string; summary: string | null;
    wstg?: string | null; reqs?: number | null; hosts?: string | null }[];
  facts: { kind: string; key: string; value: string }[];
  candidates: { id: number; klass: string; url: string; method: string; claim: string; status: string; verdict: string | null; finding_id: number | null }[];
  asks: { id: number; text: string; status: string; answer?: string | null }[];
}
interface Ev { n: number; ts: number; kind: string; [k: string]: any }

const STATUS: Record<string, string> = {
  queued: "var(--color-ink-dim)", running: "var(--color-accent)", stopping: "var(--color-warn)",
  done: "var(--color-good)", cut: "var(--color-ink-faint)", failed: "var(--color-bad)",
  "needs-you": "var(--color-warn)", stopped: "var(--color-ink-faint)",
};
const LIVE = new Set(["queued", "running", "stopping"]);

type AlwaysOn = { state: string; today: number; per_day: number; last: { host: string; picked: string; at: string } | null };

export default function Engine() {
  const toast = useToast();
  const list = useFetch<{ tasks: Task[]; always_on?: AlwaysOn }>("/api/engine/tasks");
  const [params] = useSearchParams();
  const [sel, setSel] = useState<string | null>(params.get("task"));
  const [form, setForm] = useState({ program: "", target: "", goal: "" });
  const tasks = list.data?.tasks ?? [];
  const anyLive = tasks.some((t) => LIVE.has(t.status));

  useEffect(() => {
    if (!sel && tasks.length) setSel(tasks[0].id);
  }, [tasks, sel]);
  useEffect(() => {
    if (!anyLive) return;
    const t = setInterval(() => list.refetch(), 5000);
    return () => clearInterval(t);
  }, [anyLive]);

  const create = async () => {
    try {
      const r = await api.action<{ id: string }>("/api/engine/tasks", form);
      toast("ok", "queued: the engine picks it up within 2 minutes");
      setForm({ ...form, target: "", goal: "" });
      await list.refetch();
      setSel(r.id);
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">Engine</h1>
        <p className="text-sm text-[var(--color-ink-dim)]">
          Deep work on one target: Claude plans, runs tools in a sandbox, keeps digging where it is rich and cuts it where it is thin.
          Every request goes through the strict proxy (in-scope only, the program's tag and pace, recorded). A finding needs an oracle on that traffic.
        </p>
        {list.data?.always_on && (
          <p className="mt-1 text-xs text-[var(--color-ink-dim)]">
            Always-on (fresh hosts): {list.data.always_on.state}. Today {list.data.always_on.today} of {list.data.always_on.per_day}
            {list.data.always_on.last ? `, last ${list.data.always_on.last.host}` : ""}.
          </p>
        )}
      </div>

      <Panel title="New task">
        <div className="flex flex-wrap items-end gap-2 p-3">
          <label className="text-xs text-[var(--color-ink-dim)]">Program
            <input className="mt-1 block w-48 rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1.5 text-sm"
              placeholder="handle, e.g. infomaniak" value={form.program} onChange={(e) => setForm({ ...form, program: e.target.value })} />
          </label>
          <label className="text-xs text-[var(--color-ink-dim)]">Target host
            <input className="mono mt-1 block w-64 rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1.5 text-sm"
              placeholder="api.example.com" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} />
          </label>
          <label className="flex-1 text-xs text-[var(--color-ink-dim)]">Goal (optional)
            <input className="mt-1 block w-full rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1.5 text-sm"
              placeholder="default: find a reportable bug and prove it with a benign PoC" value={form.goal}
              onChange={(e) => setForm({ ...form, goal: e.target.value })} />
          </label>
          <Btn variant="primary" onClick={create} disabled={!form.program.trim() || !form.target.trim()}>Run task</Btn>
        </div>
        <div className="px-3 pb-3 text-[11px] text-[var(--color-ink-faint)]">
          Scope and pays are checked against live data when the task starts. Where the program's rules ban scanners the task runs manual: no scanners, about one request a second, a capped request budget. Program workspaces start tasks from their Engine tab.
        </div>
      </Panel>

      <div className="grid grid-cols-[320px_1fr] gap-4">
        <Panel title={`Tasks (${tasks.length})`}>
          {list.loading && !list.data ? <Spinner /> : tasks.length === 0 ? <Empty>No tasks yet.</Empty> : (
            <div className="divide-y divide-[var(--color-border)]">
              {tasks.map((t) => (
                <button key={t.id} onClick={() => setSel(t.id)}
                  className={`block w-full px-3 py-2 text-left hover:bg-[var(--color-panel-2)] ${sel === t.id ? "bg-[var(--color-panel-2)]" : ""}`}>
                  <div className="flex items-center gap-2">
                    <span className="mono truncate text-sm">{t.target}</span>
                    <span className="ml-auto"><Badge color={STATUS[t.status]}>{t.status}</Badge></span>
                  </div>
                  <div className="mt-0.5 flex gap-2 text-[11px] text-[var(--color-ink-faint)]">
                    <span>{t.program}</span>
                    {t.richness != null && <span>richness {t.richness}/10</span>}
                    {t.counts && t.counts.candidates > 0 && <span style={{ color: "var(--color-warn)" }}>{t.counts.candidates} cand.</span>}
                    {t.counts && t.counts.asks > 0 && <span style={{ color: "var(--color-warn)" }}>needs you</span>}
                    <span className="ml-auto">{fmtAgo(t.updated_at)}</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </Panel>
        {sel ? <TaskView key={sel} tid={sel} onChange={() => list.refetch()} /> : <Panel><Empty>Pick a task.</Empty></Panel>}
      </div>
    </div>
  );
}

function TaskView({ tid, onChange }: { tid: string; onChange: () => void }) {
  const toast = useToast();
  const snap = useFetch<Snap>(`/api/engine/tasks/${tid}`);
  const [events, setEvents] = useState<Ev[]>([]);
  const after = useRef(0);
  const live = LIVE.has(snap.data?.task.status ?? "queued");

  useEffect(() => {
    let stop = false;
    const pull = async () => {
      try {
        const r = await api.get<{ events: Ev[] }>(`/api/engine/tasks/${tid}/stream?after=${after.current}`);
        if (stop || !r.events.length) return;
        after.current = r.events[r.events.length - 1].n + 1;
        setEvents((prev) => [...prev, ...r.events]);
        if (r.events.some((e) => ["status", "candidate", "intent-done", "planner", "ask"].includes(e.kind))) {
          snap.refetch(); onChange();
        }
      } catch { /* next tick */ }
    };
    pull();
    const t = setInterval(pull, live ? 2000 : 15000);
    return () => { stop = true; clearInterval(t); };
  }, [tid, live]);

  if (!snap.data) return <Panel><Spinner /></Panel>;
  const { task, intents, candidates, asks, facts } = snap.data;
  const stopTask = async () => {
    try { await api.action(`/api/engine/tasks/${tid}/stop`); toast("ok", "stopping"); snap.refetch(); onChange(); }
    catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="space-y-4">
      <Panel title={<span className="mono">{task.target}</span>}
        right={LIVE.has(task.status) ? <Btn size="sm" variant="danger" onClick={stopTask}>Stop</Btn> : undefined}>
        <div className="space-y-1 p-3 text-sm">
          <div className="flex flex-wrap gap-3">
            <Badge color={STATUS[task.status]} filled>{task.status}</Badge>
            <span className="text-[var(--color-ink-dim)]">{task.program}</span>
            {task.profile === "manual" && <Badge color="var(--color-warn)">manual</Badge>}
            {task.lead && <Badge>{task.lead}</Badge>}
            <span className="text-[var(--color-ink-dim)]">round {task.rounds}</span>
            <span className="text-[var(--color-ink-dim)]">{task.workers} tests run</span>
            {task.richness != null && <span className="text-[var(--color-ink-dim)]">richness {task.richness}/10</span>}
          </div>
          <div className="text-[var(--color-ink-dim)]">{task.goal}</div>
          {task.note && <div className="text-[var(--color-ink-faint)]">{task.note}</div>}
        </div>
      </Panel>

      {asks.length > 0 && (
        <Panel title="Needs you">
          <div className="divide-y divide-[var(--color-border)]">
            {asks.map((a) => <AskBox key={a.id} ask={a} onDone={() => { snap.refetch(); onChange(); }} />)}
          </div>
        </Panel>
      )}

      {candidates.length > 0 && (
        <Panel title={`Candidates (${candidates.length})`}>
          <div className="divide-y divide-[var(--color-border)]">
            {candidates.map((c) => (
              <div key={c.id} className="space-y-1 px-3 py-2 text-sm">
                <div className="flex items-center gap-2">
                  <Badge color={c.status === "validated" ? "var(--color-bad)" : "var(--color-warn)"} filled={c.status === "validated"}>
                    {c.status === "validated" ? `finding${c.finding_id ? ` #${c.finding_id}` : ""}` : "lead"}
                  </Badge>
                  <span className="text-[var(--color-ink-dim)]">{c.klass}</span>
                  <span className="mono truncate text-xs">{c.method} {c.url}</span>
                </div>
                <div>{c.claim}</div>
                {c.verdict && <div className="text-xs text-[var(--color-ink-faint)]">oracle: {c.verdict}</div>}
              </div>
            ))}
          </div>
        </Panel>
      )}

      <div className="grid grid-cols-2 gap-4">
        <Panel title={`Tests (${intents.length})`}>
          {intents.length === 0 ? <Empty>None yet.</Empty> : (
            <div className="divide-y divide-[var(--color-border)]">
              {intents.map((i) => (
                <div key={i.id} className="px-3 py-2 text-sm">
                  <div className="flex gap-2">
                    <span className="text-[var(--color-ink-faint)]">r{i.round}</span>
                    <span className="flex-1">{i.title}</span>
                    <Badge color={i.status === "done" ? "var(--color-good)" : i.status === "failed" ? "var(--color-bad)" : "var(--color-ink-dim)"}>{i.status}</Badge>
                  </div>
                  {(i.wstg || i.reqs) ? (
                    <div className="mt-0.5 flex gap-2 text-[11px] text-[var(--color-ink-faint)]">
                      {i.wstg && <span className="mono">{i.wstg}</span>}
                      {i.reqs ? <span>{i.reqs} requests to {(JSON.parse(i.hosts || "[]") as string[]).join(", ")}</span> : null}
                    </div>
                  ) : null}
                  {i.summary && <div className="mt-1 text-xs text-[var(--color-ink-dim)]">{i.summary}</div>}
                </div>
              ))}
            </div>
          )}
        </Panel>
        <Panel title={`Facts (${facts.length})`}>
          {facts.length === 0 ? <Empty>None yet.</Empty> : (
            <div className="max-h-96 divide-y divide-[var(--color-border)] overflow-auto">
              {facts.map((f, k) => (
                <div key={k} className="px-3 py-1.5 text-xs">
                  <Badge color={f.kind === "negative" ? "var(--color-ink-faint)" : f.kind === "lead" ? "var(--color-warn)" : "var(--color-accent)"}>{f.kind}</Badge>{" "}
                  <span className="mono">{f.key}</span>
                  {f.value && <span className="text-[var(--color-ink-dim)]"> : {f.value}</span>}
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Reasoning stream">
        {events.length === 0 ? <Empty>Nothing yet.</Empty> : (
          <div className="max-h-[36rem] space-y-1.5 overflow-auto p-3 text-xs">
            {events.map((e) => <EventRow key={e.n} e={e} />)}
          </div>
        )}
      </Panel>
    </div>
  );
}

function EventRow({ e }: { e: Ev }) {
  const [open, setOpen] = useState(false);
  const t = new Date(e.ts * 1000).toLocaleTimeString();
  const head = (label: string, color: string) => (
    <span className="mono mr-2" style={{ color }}>{t} {label}</span>
  );
  switch (e.kind) {
    case "planner":
      return (
        <div className="rounded border border-[var(--color-border)] p-2">
          {head("plan", "var(--color-accent)")}
          <b>round {e.round}</b>: richness {e.richness}/10, {e.decision}
          <div className="mt-1 text-[var(--color-ink-dim)]">{e.rationale}</div>
          {e.intents?.length > 0 && <ul className="mt-1">{e.intents.map((x: string, k: number) => <li key={k}>→ {x}</li>)}</ul>}
        </div>
      );
    case "intent":
      return <div className="pt-2 font-semibold">{head("test", "var(--color-accent)")}{e.title} <span className="text-[var(--color-ink-faint)]">({e.klass})</span></div>;
    case "thought":
      return <div className="whitespace-pre-wrap text-[var(--color-ink-dim)]">{head("think", "var(--color-ink-faint)")}{e.text}</div>;
    case "tool":
      return (
        <div>
          {head(`$ #${e.n}`, "var(--color-good)")}
          <span className="mono">{e.cmd}</span>
          {e.why && <span className="text-[var(--color-ink-faint)]"> ({e.why})</span>}
        </div>
      );
    case "result":
      return (
        <div className="pl-4">
          <button className="text-[var(--color-ink-faint)] hover:text-[var(--color-ink)]" onClick={() => setOpen(!open)}>
            {open ? "▾" : "▸"} exit {e.rc}
          </button>
          {open && <pre className="mono mt-1 max-h-64 overflow-auto whitespace-pre-wrap rounded bg-[var(--color-panel-2)] p-2">{e.out}</pre>}
        </div>
      );
    case "fact":
      return <div>{head("fact", "var(--color-accent)")}<span className="text-[var(--color-ink-faint)]">{e.fact_kind}</span> <span className="mono">{e.key}</span> {e.value}</div>;
    case "candidate":
      return (
        <div style={{ color: e.verdict === "validated" ? "var(--color-bad)" : "var(--color-warn)" }}>
          {head("candidate", "inherit")}{e.klass} {e.url}: {e.verdict}{e.finding ? ` (finding #${e.finding})` : ""}
          <div className="text-[var(--color-ink-dim)]">{e.why}</div>
        </div>
      );
    case "intent-done":
      return (
        <div className="text-[var(--color-ink-dim)]">
          {head("done", "var(--color-good)")}
          {(e.wstg || e.reqs) ? <span className="mono text-[var(--color-ink-faint)]">[{[e.wstg, e.reqs ? `${e.reqs} req` : ""].filter(Boolean).join(" · ")}] </span> : null}
          {e.summary}
        </div>
      );
    case "ask":
      return <div style={{ color: "var(--color-warn)" }}>{head("needs you", "inherit")}{e.text}</div>;
    case "answer":
      return <div style={{ color: "var(--color-accent)" }}>{head("you answered", "inherit")}{e.text}</div>;
    case "ask-dismissed":
      return <div className="text-[var(--color-ink-faint)]">{head("ask dismissed", "inherit")}</div>;
    case "error":
      return <div style={{ color: "var(--color-bad)" }}>{head("error", "inherit")}{e.error}</div>;
    case "status":
      return <div className="text-[var(--color-ink-faint)]">{head("status", "inherit")}{e.status}{e.note ? `: ${e.note}` : ""}</div>;
    default:
      return <div className="text-[var(--color-ink-faint)]">{head(e.kind, "inherit")}</div>;
  }
}

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { useFetch } from "../hooks";
import { Panel, Badge, Empty, Spinner, SortTh, Dot } from "../components/ui";
import { Btn, useToast } from "../components/controls";
import { TaskConsole } from "../components/TaskConsole";
import { LeadActions, useHostActions } from "../components/LeadActions";
import { HostDrawer } from "../components/HostDrawer";
import { GuideStream } from "../components/GuideStream";
import { AutoNote } from "../components/AutoNote";
import Console from "./Console";
import { SwapTab } from "../components/SwapTab";
import { ProgramEngine } from "../components/ProgramEngine";
import { useResizable } from "../components/useResizable";
import { getTask, setTask, clearTask, getNum, setNum, claimDone } from "../taskStore";
import { api, type WorkspacesResp, type WorkspaceSummary, type WorkspaceCandidate,
  type WorkspaceDetail, type WstgItem, type StrideThreat, type WsHost,
  type WstgReference, type WstgAction } from "../api";
import { priorityColor, stateColor, verdictColor, classColor, asArr, fmtAgo } from "../format";
import { isDemo, demoGuidance } from "../demo";

// workspace/checklist status → color (todo / in-progress / done / na / finding + program status)
const wsStatusColor: Record<string, string> = {
  todo: "var(--color-ink-faint)", "in-progress": "var(--color-warn)", done: "var(--color-good)",
  na: "var(--color-ink-faint)", finding: "var(--color-accent)",
  active: "var(--color-good)", paused: "var(--color-warn)",
};
const wsc = (s?: string) => wsStatusColor[s || ""] || "var(--color-ink-dim)";

const WSTG_STATUSES = ["todo", "in-progress", "done", "na", "finding"];
// class cycle: todo → in-progress → done → finding → todo
const CLASS_CYCLE = ["todo", "in-progress", "done", "finding"];
const STRIDE_COLS: { cat: keyof StrideBoardT; label: string }[] = [
  { cat: "S", label: "Spoofing" }, { cat: "T", label: "Tampering" }, { cat: "R", label: "Repudiation" },
  { cat: "I", label: "Info disclosure" }, { cat: "D", label: "Denial of service" }, { cat: "E", label: "Elevation of priv" },
];
type StrideBoardT = WorkspaceDetail["stride"];

// crosshair / target icon for the nav + rail
export function CrosshairIcon({ size = 15 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="2.4" fill="currentColor" stroke="none" />
      <line x1="12" y1="1.5" x2="12" y2="5.5" /><line x1="12" y1="18.5" x2="12" y2="22.5" />
      <line x1="1.5" y1="12" x2="5.5" y2="12" /><line x1="18.5" y1="12" x2="22.5" y2="12" />
    </svg>
  );
}

function CoverageBar({ done, total, height = 6, label }:
  { done: number; total: number; height?: number; label?: boolean }) {
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 overflow-hidden rounded-full bg-[var(--color-panel-2)]" style={{ height }}>
        <div className="h-full rounded-full transition-all"
          style={{ width: `${pct}%`, background: "var(--color-accent)" }} />
      </div>
      {label && <span className="mono shrink-0 text-[10px] text-[var(--color-ink-faint)]">{done}/{total} · {pct}%</span>}
    </div>
  );
}

export default function Programs() {
  const { data: list, loading: listLoading, refetch: refetchList } = useFetch<WorkspacesResp>("/api/workspaces");
  const qc = useQueryClient();
  const toast = useToast();
  const [sel, setSel] = useState<string | null>(null);
  // the bottom task drawer persists across navigation: reopen the same task on return (it keeps
  // running server-side + replays) instead of losing the view. Cleared when explicitly closed.
  const [openTask, setOpenTask] = useState<number | null>(() => getTask("drawer:programs"));
  const openTaskConsole = useCallback((tid: number) => { setOpenTask(tid); setTask("drawer:programs", tid); }, []);
  const closeTaskConsole = useCallback(() => { setOpenTask(null); clearTask("drawer:programs"); }, []);
  const [sp, setSp] = useSearchParams();

  // Deep-link from the Target Board (/programs?key=…): select that workspace once,
  // then consume the param. Otherwise default to the current workspace.
  useEffect(() => {
    if (!list?.workspaces?.length) return;
    const urlKey = sp.get("key");
    if (urlKey) {
      if (list.workspaces.some((w) => w.key === urlKey)) setSel(urlKey);
      sp.delete("key"); setSp(sp, { replace: true });
      return;
    }
    if (!sel) setSel((list.workspaces.find((w) => w.current) || list.workspaces[0]).key);
  }, [list, sp]);

  const { data: ws, loading: wsLoading, refetch: refetchWs } =
    useFetch<WorkspaceDetail>(sel ? `/api/workspaces/${encodeURIComponent(sel)}` : null, [sel]);

  // moderate polling — detail every 20s, list every 40s
  useEffect(() => {
    const a = setInterval(() => refetchWs(), 20_000);
    const b = setInterval(() => refetchList(), 40_000);
    return () => { clearInterval(a); clearInterval(b); };
  }, [refetchWs, refetchList]);

  const refresh = () => { refetchWs(); refetchList(); qc.invalidateQueries(); };

  const addProgram = async (c: WorkspaceCandidate) => {
    try {
      await api.action(`/api/workspaces`, { key: c.key, name: c.name, platform: c.platform });
      toast("ok", `${c.name} — workspace started`);
      setSel(c.key); refresh();
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="fade-in flex h-full min-h-0 gap-4">
      <ProgramRail list={list} loading={listLoading} sel={sel} onSelect={setSel} onAdd={addProgram} />

      <div className="flex min-w-0 flex-1 flex-col">
        {!sel ? (
          <Panel><Empty hint="pick a program from the left, or add one from the candidate picker">no program selected</Empty></Panel>
        ) : wsLoading && !ws ? <Spinner /> : !ws ? (
          <Panel><Empty>workspace failed to load</Empty></Panel>
        ) : (
          <WorkspaceView ws={ws} onChanged={refresh} onTask={openTaskConsole}
            onDeleted={() => { setSel(null); refetchList(); }} />
        )}
      </div>

      {openTask != null && <TaskConsole tid={openTask} onClose={closeTaskConsole}
        onChanged={() => { clearTask("drawer:programs"); refresh(); }} />}
    </div>
  );
}

// --- Left rail: program history + picker -------------------------------------
function ProgramRail({ list, loading, sel, onSelect, onAdd }:
  { list: WorkspacesResp | null; loading: boolean; sel: string | null;
    onSelect: (k: string) => void; onAdd: (c: WorkspaceCandidate) => void }) {
  const [picking, setPicking] = useState(false);
  const items = list?.workspaces || [];
  // current pinned at top, then by added_at desc
  const ordered = useMemo(() =>
    [...items].sort((a, b) => (Number(b.current) - Number(a.current)) || ((b.added_at || "") < (a.added_at || "") ? -1 : 1)),
    [items]);

  return (
    <aside className="flex w-64 shrink-0 flex-col rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)]">
      <div className="flex items-center justify-between border-b border-[var(--color-border)] px-3 py-2.5">
        <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--color-ink-dim)]">
          <CrosshairIcon size={14} /> Programs
        </h2>
        <button onClick={() => setPicking((v) => !v)} title="add a program from candidates"
          className="mono rounded border border-[var(--color-accent)]/50 px-1.5 py-0.5 text-[10px] text-[var(--color-accent)] hover:bg-[var(--color-accent)]/10">
          {picking ? "✕ close" : "+ add"}
        </button>
      </div>

      {picking && (
        <div className="border-b border-[var(--color-border)] bg-[var(--color-panel-2)] p-2">
          <div className="mb-1.5 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">candidates · under-hunted EV</div>
          {(list?.candidates || []).length === 0 ? (
            <div className="px-1 py-2 text-[11px] text-[var(--color-ink-faint)]">no candidates queued</div>
          ) : (
            <div className="space-y-1">
              {list!.candidates.map((c) => (
                <button key={c.key} onClick={() => { onAdd(c); setPicking(false); }}
                  className="flex w-full items-center gap-2 rounded border border-[var(--color-border-bright)] px-2 py-1.5 text-left transition hover:border-[var(--color-accent)]">
                  <span className="min-w-0 flex-1 truncate text-[11px] text-[var(--color-ink)]">{c.name}</span>
                  {c.platform && <Badge>{c.platform}</Badge>}
                  {c.score != null && <span className="mono text-[10px] text-[var(--color-accent)]">{c.score}</span>}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="min-h-0 flex-1 space-y-1 overflow-auto p-2">
        {loading && !items.length ? <Spinner /> : !items.length ? (
          <Empty hint="+ add starts one from a candidate">no programs yet</Empty>
        ) : ordered.map((w) => (
          <RailRow key={w.key} w={w} active={w.key === sel} onClick={() => onSelect(w.key)} />
        ))}
      </div>
    </aside>
  );
}

function RailRow({ w, active, onClick }: { w: WorkspaceSummary; active: boolean; onClick: () => void }) {
  const c = w.counts;
  return (
    <button onClick={onClick}
      className={`w-full rounded-md border px-2.5 py-2 text-left transition ${active
        ? "border-[var(--color-accent)] bg-[var(--color-accent)]/10"
        : "border-[var(--color-border)] hover:border-[var(--color-border-bright)] hover:bg-[var(--color-panel-2)]"}`}>
      <div className="flex items-center gap-1.5">
        {w.current && <span title="current program"><CrosshairIcon size={12} /></span>}
        <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-[var(--color-ink)]">{w.name}</span>
        <span className="h-1.5 w-1.5 rounded-full" style={{ background: wsc(w.status) }} title={w.status} />
      </div>
      <div className="mt-1 flex items-center gap-1.5 text-[10px] text-[var(--color-ink-faint)]">
        {w.platform && <span className="mono">{w.platform}</span>}
        <span>·</span><span>{w.status}</span>
        <span className="ml-auto mono">{c.findings}◆ · {c.hosts}h</span>
      </div>
      <div className="mt-1.5"><CoverageBar done={c.wstg_done} total={c.wstg_total} height={4} label /></div>
    </button>
  );
}

// --- Workspace view: header + sub-tabs ---------------------------------------
type Tab = "walk" | "engine" | "swap" | "guided" | "overview" | "wstg" | "stride" | "copilot" | "notes";

function WorkspaceView({ ws, onChanged, onTask, onDeleted }:
  { ws: WorkspaceDetail; onChanged: () => void; onTask: (tid: number) => void;
    onDeleted?: () => void }) {
  const [tab, setTab] = useState<Tab>("walk");
  const toast = useToast();
  const done = ws.wstg.filter((w) => w.status === "done").length;
  const total = ws.wstg.length;
  const inprog = ws.wstg.filter((w) => w.status === "in-progress").length;
  const findingsN = ws.findings.length;
  const classesDone = ws.classes.filter((c) => c.status === "done" || c.status === "finding").length;
  const strideN = (["S", "T", "R", "I", "D", "E"] as const)
    .reduce((n, c) => n + ((ws.stride?.[c] || []).length), 0);

  const setStatus = async (body: { status?: string; current?: boolean }) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/status`, body); toast("ok", "updated"); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };

  // Deleting discards the engagement record, so name exactly what is lost before asking. Host
  // notes and findings live in the ledger/ES and survive — say so, or this reads scarier than it is.
  const del = async () => {
    const threats = (["S", "T", "R", "I", "D", "E"] as const)
      .reduce((n, c) => n + ((ws.stride?.[c] || []).length), 0);
    const worked = ws.wstg.filter((w) => w.status !== "todo").length;
    const openF = (ws.followups || []).filter((f) => f.status === "open").length;
    const lost = [
      worked && `${worked} worked WSTG item${worked > 1 ? "s" : ""}`,
      threats && `${threats} STRIDE threat${threats > 1 ? "s" : ""}`,
      ws.notes.length && `${ws.notes.length} note${ws.notes.length > 1 ? "s" : ""}`,
      openF && `${openF} open follow-up${openF > 1 ? "s" : ""}`,
    ].filter(Boolean).join(", ");
    const ok = confirm(
      `Delete the "${ws.name}" workspace?\n\n` +
      (lost ? `This discards: ${lost}.\n\n` : "Nothing has been worked in it yet.\n\n") +
      "Host notes and findings are NOT affected — they live in the ledger and ES.\n\nThis cannot be undone."
    );
    if (!ok) return;
    try {
      await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/delete`);
      toast("ok", `${ws.name} deleted`);
      onDeleted?.();
      onChanged();
    } catch (e: any) { toast("err", e.message); }
  };

  // jump to the Guided walkthrough focused on a specific test/category — from any tab.
  // GuidedTab reads its step index from storage on mount, so we set it then switch tabs.
  const goToStep = useCallback((phase: "stride" | "wstg", key: string) => {
    const i = phase === "stride"
      ? STRIDE_COLS.findIndex((c) => c.cat === key)
      : STRIDE_COLS.length + ws.wstg.findIndex((w) => w.id === key);
    if (i >= 0) { setNum(`guided-idx:${ws.key}`, i); setTab("guided"); }
  }, [ws.wstg, ws.key]);

  const tabs: { id: Tab; label: string }[] = [
    // STRIDE sits BEFORE WSTG: the pipeline has already done the enumeration those first WSTG
    // categories would cover (hosts/tech/endpoints/params are in ES before a program is opened),
    // so the threat model can be evidence-grounded immediately — and it is what aims the walk.
    // Walk view first (operator 2026-12-02): the same clean board the published walk artifact
    // shows, rendered live from this workspace by tools/walk_report.py.
    { id: "walk", label: "Walk view" },
    // Engine (v4 item 7): run engine tasks on this program, answer what they need, coverage from
    // the tests they actually ran.
    { id: "engine", label: "⚡ Engine" },
    // A/B swaps (v4 2026-12-18): live authz candidates from the operator's own browsing.
    { id: "swap", label: "A/B swaps" },
    { id: "guided", label: "◎ Guided" }, { id: "overview", label: "Overview" },
    { id: "stride", label: `STRIDE · ${strideN}` },
    { id: "wstg", label: `WSTG · ${done}/${total}` },
    { id: "copilot", label: "✦ Co-Pilot" }, { id: "notes", label: "Notes / Timeline" },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col space-y-4">
      {/* header */}
      <Panel>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="truncate text-lg font-semibold text-[var(--color-ink)]">{ws.name}</h1>
              {ws.platform && <Badge>{ws.platform}</Badge>}
              <Badge color={wsc(ws.status)} filled>{ws.status}</Badge>
              {ws.current && <Badge color="var(--color-accent)"><span className="inline-flex items-center gap-1"><CrosshairIcon size={10} />current</span></Badge>}
            </div>
            {ws.added_at && <div className="mt-1 text-[11px] text-[var(--color-ink-faint)]">started {fmtAgo(ws.added_at)}</div>}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {["active", "paused", "done"].map((s) => (
              <button key={s} onClick={() => setStatus({ status: s })} disabled={ws.status === s}
                className="mono rounded border px-2 py-1 text-[11px] transition disabled:opacity-100"
                style={ws.status === s
                  ? { borderColor: wsc(s), color: "#0a0e14", background: wsc(s) }
                  : { borderColor: "var(--color-border-bright)", color: "var(--color-ink-dim)" }}>
                {s}
              </button>
            ))}
            {!ws.current && <Btn size="sm" variant="primary" onClick={() => setStatus({ current: true })}>set current</Btn>}
            <button onClick={del} title="delete this workspace"
              className="mono rounded border border-[var(--color-border)] px-2 py-1 text-[11px] text-[var(--color-ink-faint)] transition hover:border-[var(--color-bad)] hover:text-[var(--color-bad)]">
              ✕ delete
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-4">
          <div className="min-w-[220px] flex-1">
            <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">
              <span>WSTG coverage</span><span className="mono">{inprog} in progress</span>
            </div>
            <CoverageBar done={done} total={total} height={8} label />
          </div>
          <HeaderCount label="findings" value={findingsN} />
          <HeaderCount label="hosts" value={ws.hosts.length} />
          <HeaderCount label="classes done" value={`${classesDone}/${ws.classes.length}`} />
        </div>
      </Panel>

      {/* sub-tabs */}
      <div className="flex flex-wrap items-center gap-1.5">
        {tabs.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`rounded-md border px-3 py-1.5 text-xs transition ${tab === t.id
              ? "border-[var(--color-accent)] text-[var(--color-accent)]"
              : "border-[var(--color-border-bright)] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)]"}`}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "walk" && <WalkTab wsKey={ws.key} />}
      {tab === "engine" && <ProgramEngine ws={ws} />}
      {tab === "swap" && <SwapTab wsKey={ws.key} />}
      {tab === "guided" && <GuidedTab ws={ws} onChanged={onChanged} onTask={onTask} />}
      {tab === "overview" && (
        <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-4">
          <StageFindings ws={ws} onGoToStep={goToStep} />
          <OverviewTab ws={ws} onChanged={onChanged} onTask={onTask} />
        </div>
      )}
      {tab === "wstg" && <WstgTab ws={ws} onChanged={onChanged} onGoToStep={goToStep} onTask={onTask} />}
      {tab === "copilot" && (
        <div className="min-h-0 flex-1 overflow-hidden">
          <Console
            sidKey={`recon_console_sid:${ws.key}`}
            seed={
              `We are working the "${ws.name}" bug-bounty program (${ws.platform || "?"}) in its recon-ctl workspace.\n` +
              `Coverage so far: WSTG ${done}/${total} worked, ${strideN} STRIDE threats modelled, ` +
              `${ws.findings.length} findings, ${ws.hosts.length} in-scope hosts joined.\n` +
              `Scope + pays gates and the PoC-or-GTFO doctrine apply. Keep answers specific to this program.`
            } />
        </div>
      )}
      {tab === "stride" && <StrideTab ws={ws} onChanged={onChanged} onGoToStep={goToStep} />}
      {tab === "notes" && <NotesTab ws={ws} onChanged={onChanged} />}
    </div>
  );
}

// The walk board in a sandboxed iframe: its own CSS and its expand/collapse/tab script stay
// isolated from the app, and srcdoc carries the HTML because an iframe src cannot send the
// token header every /api call needs. Refetched each time the tab opens, so it is never stale.
function WalkTab({ wsKey }: { wsKey: string }) {
  const { data, loading, refetch } = useFetch<{ html: string }>(`/api/workspaces/${encodeURIComponent(wsKey)}/walk`, [wsKey]);
  useEffect(() => { refetch(); }, [refetch]);
  if (loading && !data) return <Spinner />;
  if (!data?.html) return <Empty>no walk recorded for this program yet</Empty>;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="mb-1.5 flex justify-end">
        <button onClick={() => refetch()} className="text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-accent)]">refresh</button>
      </div>
      <iframe title="walk view" sandbox="allow-scripts allow-popups" srcDoc={data.html}
        className="min-h-[70vh] w-full flex-1 rounded-lg border border-[var(--color-border)] bg-[#06090A]" />
    </div>
  );
}

function HeaderCount({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-3 py-1.5 text-center">
      <div className="mono text-lg font-semibold leading-none text-[var(--color-ink)]">{value}</div>
      <div className="mt-1 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">{label}</div>
    </div>
  );
}

// --- Overview tab: hosts + findings + class grid -----------------------------
function OverviewTab({ ws, onChanged, onTask }:
  { ws: WorkspaceDetail; onChanged: () => void; onTask: (tid: number) => void }) {
  const hostActions = useHostActions();
  const [expanded, setExpanded] = useState<string | null>(null);
  const [drawer, setDrawer] = useState<string | null>(null);
  const [sort, setSort] = useState("triage_score");
  const [order, setOrder] = useState<"asc" | "desc">("desc");
  const toast = useToast();

  const onSort = (col: string) => {
    if (sort === col) setOrder((o) => (o === "asc" ? "desc" : "asc"));
    else { setSort(col); setOrder("desc"); }
  };
  const hosts = useMemo(() => {
    const dir = order === "asc" ? 1 : -1;
    return [...ws.hosts].sort((a: any, b: any) => {
      const av = a[sort] ?? "", bv = b[sort] ?? "";
      return av < bv ? -dir : av > bv ? dir : 0;
    });
  }, [ws.hosts, sort, order]);

  const cycleClass = async (cls: string, cur: string) => {
    const next = CLASS_CYCLE[(CLASS_CYCLE.indexOf(cur) + 1) % CLASS_CYCLE.length];
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/class`, { cls, status: next }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-auto pb-4">
      <Panel title="in-scope + paying hosts" right={<span className="text-[10px] text-[var(--color-ink-faint)]">{ws.hosts.length} · row → inline testing</span>} className="!p-0">
        {!hosts.length ? <div className="p-4"><Empty hint="run recon lanes to populate the program surface">no hosts yet</Empty></div> : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[var(--color-border)] text-[11px] uppercase tracking-wider text-[var(--color-ink-faint)]">
                <th className="w-6 px-2 py-2" />
                <SortTh label="pri" col="triage_priority" active={sort} order={order} onSort={onSort} />
                <SortTh label="host" col="host" active={sort} order={order} onSort={onSort} />
                <SortTh label="tech" />
                <SortTh label="classes" />
                <SortTh label="score" col="triage_score" active={sort} order={order} onSort={onSort} />
                <SortTh label="flags" align="right" className="!px-4" />
              </tr>
            </thead>
            <tbody>
              {hosts.map((h: WsHost) => (
                <HostRow key={h.host} h={h} expanded={expanded === h.host}
                  onToggle={() => setExpanded((e) => (e === h.host ? null : h.host))}
                  onDrawer={() => setDrawer(h.host)} actions={hostActions} onTask={onTask} onChanged={onChanged} />
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="findings" right={<Badge color="var(--color-accent)">{ws.findings.length}</Badge>}>
          {!ws.findings.length ? <Empty>no findings on this program</Empty> : (
            <div className="space-y-1.5">
              {ws.findings.map((f) => (
                <div key={f.id} className="flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1.5">
                  <Badge color={stateColor[f.state] || "var(--color-ink-dim)"} filled>{f.state}</Badge>
                  <button onClick={() => setDrawer(f.host)} className="mono min-w-0 flex-1 truncate text-left text-[11px] text-[var(--color-ink)] hover:text-[var(--color-accent)]" title={f.host}>{f.host}</button>
                  {f.vuln_class && <Badge color={classColor[f.vuln_class] || "var(--color-ink-dim)"}>{f.vuln_class}</Badge>}
                  {f.ai_verdict && <Badge color={verdictColor[f.ai_verdict] || "var(--color-ink-dim)"}>{f.ai_verdict}</Badge>}
                  {f.score != null && <span className="mono shrink-0 text-[10px] text-[var(--color-ink-faint)]">{f.score}</span>}
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="bug-class coverage" right={<span className="text-[10px] text-[var(--color-ink-faint)]">click to cycle</span>}>
          {!ws.classes.length ? <Empty>no classes tracked</Empty> : (
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
              {ws.classes.map((c) => (
                <button key={c.cls} onClick={() => cycleClass(c.cls, c.status)} title={`${c.cls}: ${c.status} — click to advance`}
                  className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-left transition hover:border-[var(--color-border-bright)]"
                  style={{ borderColor: `${wsc(c.status)}55`, background: `${wsc(c.status)}12` }}>
                  <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: wsc(c.status) }} />
                  <span className="mono min-w-0 flex-1 truncate text-[11px] text-[var(--color-ink)]">{c.cls}</span>
                  <span className="text-[9px] uppercase tracking-wider text-[var(--color-ink-faint)]">{c.status === "in-progress" ? "wip" : c.status}</span>
                </button>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {drawer && <HostDrawer host={drawer} onClose={() => setDrawer(null)} onChanged={onChanged} />}
    </div>
  );
}

function HostRow({ h, expanded, onToggle, onDrawer, actions, onTask, onChanged }:
  { h: WsHost; expanded: boolean; onToggle: () => void; onDrawer: () => void;
    actions: any[]; onTask: (tid: number) => void; onChanged: () => void }) {
  return (
    <>
      <tr className="border-b border-[var(--color-border)]/50 hover:bg-[var(--color-panel-2)]">
        <td className="px-2 py-2 text-center">
          <button onClick={onToggle} title={expanded ? "collapse" : "inline testing"}
            className="text-[var(--color-ink-faint)] hover:text-[var(--color-accent)]">{expanded ? "▾" : "▸"}</button>
        </td>
        <td className="px-2 py-2">{h.triage_priority && <Badge color={priorityColor[h.triage_priority] || "var(--color-ink-dim)"}>{h.triage_priority}</Badge>}</td>
        <td className="mono max-w-xs truncate px-2 py-2 text-xs text-[var(--color-ink)]">
          <button onClick={onDrawer} className="truncate hover:text-[var(--color-accent)]" title={h.host}>{h.host}</button>
        </td>
        <td className="max-w-[130px] truncate px-2 py-2 text-[11px] text-[var(--color-ink-faint)]">{asArr(h.tech).slice(0, 3).join(", ") || "—"}</td>
        <td className="max-w-[130px] truncate px-2 py-2 text-[11px] text-[var(--color-ink-faint)]">{asArr(h.triage_classes).slice(0, 3).join(", ") || "—"}</td>
        <td className="mono px-2 py-2 text-xs">{h.triage_score ?? "—"}</td>
        <td className="px-4 py-2 text-right">
          <div className="flex justify-end gap-1">
            {h.triage_true_fresh && <Badge color="var(--color-accent)">fresh</Badge>}
            {h.triage_kev_match && <Badge color="var(--color-bad)">kev</Badge>}
            {h.takeover_confirmed && <Badge color="var(--color-bad)">takeover</Badge>}
            {h.js_secret_hit && <Badge color="var(--color-warn)">secret</Badge>}
            {!!h.host_notes_count && <Badge>📝{h.host_notes_count}</Badge>}
          </div>
        </td>
      </tr>
      {expanded && (
        <tr className="border-b border-[var(--color-border)]/50 bg-[var(--color-bg)]">
          <td colSpan={7} className="px-4 py-2.5">
            <div className="flex items-center gap-2">
              <span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">test · VPN-gated:</span>
              <LeadActions host={h.host} vulnClass={asArr(h.triage_classes)[0] || null} actions={actions} onTask={onTask} onChanged={onChanged} />
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// --- Guided walkthrough: STRIDE → WSTG, one step at a time, AI-driven --------
type GuideStep = { phase: "stride" | "wstg"; key: string };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// The guide prompt asks Claude to end with `STEP-RESULT: <done|finding|na|manual> — <summary>`.
// The output is raw stream-json, so the sentinel lives inside a JSON string; scan the joined
// text and stop the summary at the first quote / escape / real newline. Last match wins.
function parseStepResult(raw: string): { status: "done" | "finding" | "na" | "manual"; summary: string } {
  const ms = [...raw.matchAll(/STEP-RESULT:\s*(done|finding|na|manual)\b[ \t]*[—:-]*[ \t]*([^\r\n"\\]*)/gi)];
  const m = ms[ms.length - 1];
  if (!m) return { status: "done", summary: "" };
  return { status: m[1].toLowerCase() as any, summary: (m[2] || "").replace(/\s+/g, " ").trim().slice(0, 400) };
}

// Poll a spawned guide task until it leaves `running` (or auto-drive is cancelled / times out).
// `timedOut` distinguishes a genuine stall (still running past maxMs) from a clean finish, so the
// auto-driver can pause GRACEFULLY on a timeout instead of silently marking a half-done step.
async function pollGuideTask(tid: number, alive: () => boolean, maxMs = 6 * 60 * 1000):
  Promise<{ state: string; text: string; timedOut: boolean }> {
  const t0 = Date.now();
  const read = async () => {
    try {
      const r = await api.get<{ state: string; lines: string[] }>(`/api/tasks/${tid}`);
      return { state: r.state, text: (r.lines || []).join("\n") };
    } catch { return null; }
  };
  while (alive() && Date.now() - t0 < maxMs) {
    await sleep(2500);
    if (!alive()) break;
    const r = await read();
    if (r && r.state !== "running") return { ...r, timedOut: false };
  }
  const last = (await read()) || { state: "unknown", text: "" };
  return { ...last, timedOut: alive() && last.state === "running" };
}

// --- surface-aware relevance -------------------------------------------------
// Which WSTG tests actually apply to THIS program's real attack surface, derived from the live
// signals (host tech, candidate classes, findings). Used to FOCUS relevant steps and FLAG likely-
// N/A ones — never to auto-mark (the operator verifies before skipping; no premature exhaustion).
type ProgSignals = { classes: Set<string>; tech: Set<string>; hasApi: boolean; hasAuth: boolean; hasJs: boolean };

function programSignals(ws: WorkspaceDetail): ProgSignals {
  const classes = new Set<string>(), tech = new Set<string>();
  ws.hosts.forEach((h: any) => {
    asArr(h.triage_classes).forEach((c) => classes.add(String(c).toLowerCase()));
    asArr(h.tech).forEach((t) => tech.add(String(t).toLowerCase()));
  });
  ws.findings.forEach((f) => f.vuln_class && classes.add(f.vuln_class.toLowerCase()));
  const all = [...classes, ...tech];
  const has = (kw: string) => all.some((s) => s.includes(kw));
  return {
    classes, tech,
    hasApi: has("api") || has("graphql") || has("swagger") || has("openapi") || has("rest") || has("apollo"),
    hasAuth: has("auth") || has("login") || has("oauth") || has("jwt") || has("session") || has("account")
      || has("idor") || has("bac") || has("cognito") || has("okta") || has("keycloak"),
    hasJs: has("react") || has("vue") || has("angular") || has("next") || has("svelte") || has("javascript") || has("spa"),
  };
}

// WSTG category → the vuln classes it targets + an optional surface it REQUIRES (absent ⇒ likely N/A)
const WSTG_REL: Record<string, { classes: string[]; needs?: "api" | "auth" }> = {
  INFO: { classes: [] }, CONF: { classes: ["misconfig", "exposure", "bucket", "secret", "takeover", "cors"] },
  IDNT: { classes: ["idor", "bac", "account"], needs: "auth" },
  ATHN: { classes: ["auth", "login", "jwt", "oauth", "cognito"], needs: "auth" },
  ATHZ: { classes: ["idor", "bac", "bola", "privesc"], needs: "auth" },
  SESS: { classes: ["session", "csrf", "jwt", "cookie"], needs: "auth" },
  INPV: { classes: ["xss", "sqli", "ssti", "xxe", "injection", "ssrf", "redirect", "lfi", "rce", "nosqli"] },
  ERRH: { classes: ["error", "disclosure"] }, CRYP: { classes: ["tls", "crypto", "cipher"] },
  BUSL: { classes: ["logic", "race", "workflow"] },
  CLNT: { classes: ["xss", "dom", "postmessage", "cors", "clickjacking", "csp"] },
  APIT: { classes: ["api", "graphql", "rest", "bola"], needs: "api" },
};

type Relevance = { level: "hot" | "cold" | null; reason: string; hosts: string[] };

// Generated relevance → the board's hot/cold lens. `medium` stays neutral on purpose: it is a
// "worth doing, not first" signal and painting it hot would flatten the ranking we just derived.
const GEN_LEVEL: Record<string, Relevance["level"]> = {
  high: "hot", medium: null, low: "cold", na: "cold",
};

function wstgRelevance(it: WstgItem | undefined, sig: ProgSignals, ws: WorkspaceDetail): Relevance {
  // A model generated from the REAL surface beats the static category heuristic below, which
  // only knows "this category targets these class keywords" — it has never seen this program.
  if (it?.relevance) {
    return {
      level: GEN_LEVEL[it.relevance] ?? null,
      reason: it.rationale || `ranked ${it.relevance} from the program surface`,
      hosts: asArr(it.targets),
    };
  }
  const R = it && WSTG_REL[it.category];
  if (!R) return { level: null, reason: "", hosts: [] };
  const matched = R.classes.filter((c) => [...sig.classes].some((pc) => pc.includes(c) || c.includes(pc)));
  const hosts = ws.hosts.filter((h: any) =>
    asArr(h.triage_classes).some((c) => R.classes.some((rc) => String(c).toLowerCase().includes(rc)))
  ).map((h: any) => h.host);
  const finding = ws.findings.some((f) => f.vuln_class && R.classes.some((rc) => f.vuln_class!.toLowerCase().includes(rc)));
  if (finding) return { level: "hot", reason: `confirmed ${matched[0] || "finding"} on this program`, hosts };
  if (matched.length) return { level: "hot", reason: `surface for ${matched.slice(0, 3).join(", ")}`, hosts };
  if (R.needs === "api" && !sig.hasApi) return { level: "cold", reason: "no API / GraphQL surface detected yet", hosts: [] };
  if (R.needs === "auth" && !sig.hasAuth) return { level: "cold", reason: "no authenticated surface detected yet", hosts: [] };
  return { level: null, reason: "", hosts: [] };
}

function GuidedTab({ ws, onChanged, onTask }:
  { ws: WorkspaceDetail; onChanged: () => void; onTask: (tid: number) => void }) {
  const toast = useToast();
  const hostActions = useHostActions();
  const { data: ref } = useFetch<WstgReference>("/api/wstg/reference");
  const enc = encodeURIComponent(ws.key);
  // Resume the step the operator was last on for THIS program (survives navigation/reload).
  // -1 means "never opened this program" — see the landing effect below, which picks a starting
  // point instead of always dropping on step 1.
  const [idx, setIdx] = useState(() => getNum(`guided-idx:${ws.key}`, -1));
  const [host, setHost] = useState("");
  const [canned, setCanned] = useState<string | null>(null);
  // tid of the guidance task streaming into the current step's GuideBox (rendered as markdown).
  // Persisted per (program, phase, step) so navigating away and back RECONNECTS to the still-
  // running/finished task instead of re-spawning it (which would waste tokens).
  const [guideTid, setGuideTid] = useState<number | null>(null);
  const [guideSid, setGuideSid] = useState<string | null>(null);
  const guideKey = useCallback((phase: string, key: string) => `guide:${ws.key}:${phase}:${key}`, [ws.key]);
  // The step's Claude SESSION, kept alongside its task so a step stays a conversation across
  // navigation — replying to it is how the operator reports back ("account A is created").
  const sidKey = useCallback((phase: string, key: string) => `guidesid:${ws.key}:${phase}:${key}`, [ws.key]);
  // live "program intel" panel — the data + notes needed to make decisions while working a step
  const [showIntel, setShowIntel] = useState(() => getNum(`guided-intel:${ws.key}`, 0) === 1);
  useEffect(() => { setNum(`guided-intel:${ws.key}`, showIntel ? 1 : 0); }, [showIntel, ws.key]);
  const [drawer, setDrawer] = useState<string | null>(null);
  const [showMap, setShowMap] = useState(false);
  const [auto, setAuto] = useState(false);
  // legible auto-drive status: which step + which stage of the pick→guide→mark→advance cycle
  type DriveStage = "spawning" | "in-progress" | "streaming" | "marked" | "error";
  const [driveInfo, setDriveInfo] = useState<{ n: number; total: number; label: string; stage: DriveStage } | null>(null);
  // "phase:key" of the step currently being worked (manual guide or auto-drive) — drives the pulse.
  const [working, setWorking] = useState<string | null>(null);

  // ordered walkthrough: 6 STRIDE categories, then all WSTG tests in canonical order
  const steps = useMemo<GuideStep[]>(() => [
    ...STRIDE_COLS.map((c) => ({ phase: "stride" as const, key: c.cat })),
    ...ws.wstg.map((w) => ({ phase: "wstg" as const, key: w.id })),
  ], [ws.wstg]);

  const strideCount = useMemo(() => (["S", "T", "R", "I", "D", "E"] as const)
    .reduce((n, c) => n + ((ws.stride?.[c] || []).length), 0), [ws.stride]);

  // WHERE A PROGRAM OPENS. Landing on step 1/103 — an empty STRIDE box — is the checklist-driven
  // opening WSTG argues against ("derive security-risk-driven test cases to validate the most
  // likely attack scenarios"). So: no threat model yet ⇒ start at STRIDE, because modelling is
  // genuinely the first job. Model exists ⇒ open on the highest-relevance test still untouched,
  // which is what the model was FOR. Only applies on first open; an explicit position is kept.
  useEffect(() => {
    if (idx >= 0) return;
    // Threats alone are not enough to aim the walk: without a RANKING, "jump to the best test"
    // degrades to "jump to WSTG-INFO-01" — the alphabetical walk this is meant to replace. So
    // require a real ranking before leaving STRIDE.
    const ranked = ws.wstg.some((w) => w.relevance);
    if (!strideCount || !ranked) { setIdx(0); return; }
    const rank: Record<string, number> = { high: 0, medium: 1, low: 3, na: 9 };
    let best = -1, bestRank = 99;
    ws.wstg.forEach((w) => {
      if ((w.status || "todo") !== "todo") return;
      const r = rank[w.relevance || ""] ?? 2;      // unranked sits between medium and low
      if (r < bestRank) {
        const i = steps.findIndex((s) => s.phase === "wstg" && s.key === w.id);
        if (i >= 0) { best = i; bestRank = r; }
      }
    });
    setIdx(best >= 0 ? best : 0);
  }, [idx, strideCount, ws.wstg, steps]);

  const wstgById = useMemo(() => new Map(ws.wstg.map((w) => [w.id, w])), [ws.wstg]);
  // surface-aware relevance per WSTG test (hot = matches surface/findings, cold = likely N/A)
  const sig = useMemo(() => programSignals(ws), [ws.hosts, ws.findings]);
  const relMap = useMemo(() => {
    const m = new Map<string, Relevance>();
    ws.wstg.forEach((it) => m.set(it.id, wstgRelevance(it, sig, ws)));
    return m;
  }, [ws.wstg, sig, ws.hosts, ws.findings]);
  const isCovered = (s: GuideStep) =>
    s.phase === "stride" ? (ws.stride[s.key as keyof StrideBoardT] || []).length > 0
      : (wstgById.get(s.key)?.status || "todo") !== "todo";

  const strideCovered = STRIDE_COLS.filter((c) => (ws.stride[c.cat] || []).length > 0).length;
  const wstgCovered = ws.wstg.filter((w) => w.status !== "todo").length;

  // reset per-step scratch when the focus changes (auto-drive re-arms `working` after the
  // guide task spawns, so clearing here doesn't fight it)
  useEffect(() => {
    setHost(""); setCanned(null); setWorking(null);
    // reconnect to this step's persisted guide task (if any) instead of clearing the box
    const s = steps[Math.min(Math.max(0, idx), Math.max(0, steps.length - 1))];
    setGuideTid(s ? getTask(guideKey(s.phase, s.key)) : null);
    setGuideSid(s ? localStorage.getItem(sidKey(s.phase, s.key)) : null);
  }, [idx, steps, guideKey, sidKey]);
  // remember the current step per program so returning resumes here
  useEffect(() => { if (idx >= 0) setNum(`guided-idx:${ws.key}`, idx); }, [idx, ws.key]);

  const clamped = Math.min(Math.max(0, idx), Math.max(0, steps.length - 1));
  const step = steps[clamped];

  const wsRef = useRef(ws); wsRef.current = ws;

  // FIX 1: the moment a WSTG step's guide task is spawned, flip it to in-progress so the UI shows
  // it's being worked. Only when currently `todo` — never regress a done/finding/na step on re-guide.
  const markWstgInProgress = useCallback(async (id: string) => {
    const cur = wsRef.current.wstg.find((x) => x.id === id)?.status;
    if (cur && cur !== "todo") return;
    try {
      await api.action(`/api/workspaces/${enc}/wstg`, { id, status: "in-progress", note: "[auto-drive] working…" });
      onChanged();
    } catch { /* non-fatal — the guide still streams */ }
  }, [enc, onChanged]);

  // Advance by RISK, not by position. Walking 1→103 in order is the checklist-driven approach
  // WSTG argues against; once a model exists it has already said which tests matter for this app,
  // so "next" should honour that. Without a ranking this falls back to the old sequential scan,
  // and a model-declared `na` is never walked into (the operator can still reach it via the map).
  const jumpNextUncovered = () => {
    const RANK: Record<string, number> = { high: 0, medium: 1, low: 3, na: 9 };
    const ranked = ws.wstg.some((w) => w.relevance);
    let best = -1, bestRank = 99, bestDist = Infinity;
    for (let i = 1; i <= steps.length; i++) {
      const j = (clamped + i) % steps.length;
      const st = steps[j];
      if (isCovered(st)) continue;
      if (!ranked) { setIdx(j); return; }
      let r = 2;                                  // STRIDE + unranked sit between medium and low
      if (st.phase === "wstg") {
        const rel = wstgById.get(st.key)?.relevance;
        if (rel === "na") continue;
        r = RANK[rel ?? ""] ?? 2;
      }
      if (r < bestRank || (r === bestRank && i < bestDist)) { best = j; bestRank = r; bestDist = i; }
    }
    if (best >= 0) { setIdx(best); return; }
    toast("ok", ranked ? "nothing ranked left to work — check the map for skipped tests"
                       : "every step is covered — nothing left uncovered");
  };

  const guide = async (phase: "stride" | "wstg", id: string, h?: string) => {
    if (isDemo()) { setCanned(demoGuidance(phase, id)); return; }
    setCanned(null);
    try {
      const t = await api.action<{ id: number; session_id?: string }>(`/api/workspaces/${enc}/guide`,
        { phase, id, host: h || undefined });
      toast("ok", `Claude guidance #${t.id} — streaming below`);
      setGuideTid(t.id);                         // stream+render it inline in this step's GuideBox
      setTask(guideKey(phase, id), t.id);        // persist so navigating away + back reconnects
      // Keep the SESSION, not just the task: without it a step is one-shot and the operator
      // cannot tell it anything afterwards ("I signed up as account A — continue").
      if (t.session_id) { setGuideSid(t.session_id); localStorage.setItem(sidKey(phase, id), t.session_id); }
      setWorking(`${phase}:${id}`);              // pulse this step while its guidance streams
      if (phase === "wstg") markWstgInProgress(id);  // FIX 1: show it as in-progress immediately
    } catch (e: any) { toast("err", e.message); }
  };

  // --- Auto-drive: walk uncovered steps semi-autonomously ---------------------
  // Guide the current uncovered step with Claude, stream it into the TaskConsole, auto-mark it
  // (done / finding / na) + write an outcome note when the task finishes, then advance. Pauses
  // naturally on a finding, a step needing manual action (account signup / operator-run tool), or
  // a failure — and whenever the operator toggles it off. Refs keep the async loop off stale state.
  const autoRef = useRef(false); autoRef.current = auto;
  const hostRef = useRef(host); hostRef.current = host;
  const clampedRef = useRef(clamped); clampedRef.current = clamped;
  const stepsRef = useRef(steps); stepsRef.current = steps;

  const coveredNow = (s: GuideStep): boolean => {
    const w = wsRef.current;
    return s.phase === "stride"
      ? (w.stride[s.key as keyof StrideBoardT] || []).length > 0
      : (w.wstg.find((x) => x.id === s.key)?.status || "todo") !== "todo";
  };

  useEffect(() => {
    if (!auto || isDemo()) return;
    let cancelled = false;
    const alive = () => !cancelled && autoRef.current;
    const localDone = new Set<string>();
    const stepsL = stepsRef.current;
    const covered = (s: GuideStep) => localDone.has(s.phase + s.key) || coveredNow(s);
    const findNext = (from: number) => {
      for (let i = 1; i <= stepsL.length; i++) {
        const j = (from + i) % stepsL.length;
        if (!covered(stepsL[j])) return j;
      }
      return -1;
    };

    const driveStep = async (s: GuideStep, j: number):
      Promise<{ pause: boolean; reason?: string; err?: boolean }> => {
      const label = s.phase === "stride" ? `STRIDE ${s.key}` : s.key;
      const stage = (st: DriveStage) => setDriveInfo({ n: j + 1, total: stepsL.length, label, stage: st });

      // 1. spawn the guide task and stream it into the console
      stage("spawning");
      let tid: number;
      try {
        const b: any = { phase: s.phase, id: s.key };
        if (s.phase === "wstg" && hostRef.current) b.host = hostRef.current;
        const t = await api.action<{ id: number }>(`/api/workspaces/${enc}/guide`, b);
        tid = t.id; setGuideTid(t.id); setTask(guideKey(s.phase, s.key), t.id);   // stream inline + persist for reconnect
      } catch (e: any) { return { pause: true, reason: `guide spawn failed: ${e.message}`, err: true }; }
      if (!alive()) return { pause: false };

      // 2. FIX 1: mark in-progress the moment the task is spawned, and pulse this step
      setWorking(s.phase + ":" + s.key);
      if (s.phase === "wstg") { stage("in-progress"); await markWstgInProgress(s.key); }

      // 3. poll to completion
      stage("streaming");
      const res = await pollGuideTask(tid, alive);
      if (!alive()) return { pause: false };
      if (res.timedOut) return { pause: true, reason: `guide task #${tid} timed out — paused (left in-progress)`, err: true };
      if (res.state === "failed") return { pause: true, reason: `guide task #${tid} failed — paused`, err: true };

      // 4. apply the final verdict from STEP-RESULT + write the outcome note
      const { status, summary } = parseStepResult(res.text);
      const note = `[auto-drive #${tid}] ${summary || "Claude drove this step — see task output."}`.slice(0, 1900);
      try {
        if (s.phase === "wstg") {
          const st = status === "finding" ? "finding" : status === "na" ? "na"
            : status === "manual" ? "in-progress" : "done";
          await api.action(`/api/workspaces/${enc}/wstg`, { id: s.key, status: st, note });
        } else {
          await api.action(`/api/workspaces/${enc}/stride`,
            { cat: s.key, threat: `[auto-drive] ${summary || `threat-modeled via Claude — task #${tid}`}` });
        }
        onChanged();
      } catch (e: any) { return { pause: true, reason: `auto-mark failed: ${e.message}`, err: true }; }

      stage("marked");
      localDone.add(s.phase + s.key);
      if (status === "manual")
        return { pause: true, reason: `${s.key} needs a manual action (account signup / operator-run tool) — paused` };
      if (status === "finding")
        return { pause: true, reason: `${s.key} → FINDING flagged — paused for you to review` };
      return { pause: false };
    };

    (async () => {
      let j = coveredNow(stepsL[clampedRef.current]) ? findNext(clampedRef.current) : clampedRef.current;
      while (alive()) {
        if (j < 0) { toast("ok", "auto-drive complete — every step is covered"); setAuto(false); break; }
        setIdx(j);
        const out = await driveStep(stepsL[j], j);
        if (!alive()) break;
        if (out.pause) {
          if (out.err) setDriveInfo((d) => (d ? { ...d, stage: "error" } : d));
          toast(out.err ? "err" : "info", out.reason || "auto-drive paused");
          setAuto(false);
          break;
        }
        j = findNext(j);
      }
      setWorking(null);
      // leave the last driveInfo visible on error so the operator sees where it stopped;
      // on a clean finish the banner disappears with `auto`.
    })();

    return () => { cancelled = true; setDriveInfo(null); setWorking(null); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auto]);

  // Jump to the WSTG step a threat points at. WSTG's own guidance is that the threat model
  // devises the battery of tests; without this the board and the checklist stay disconnected.
  const jumpToWstg = useCallback((wid: string) => {
    const i = steps.findIndex((s) => s.phase === "wstg" && s.key === wid);
    if (i >= 0) setIdx(i);
  }, [steps]);

  const workingIdx = useMemo(
    () => (working ? steps.findIndex((s) => `${s.phase}:${s.key}` === working) : -1),
    [working, steps]);
  const focusActive = working === `${step?.phase}:${step?.key}`;
  // a persisted guide task that no longer exists server-side (backend restart / pruned) — drop it
  const onGuideDead = useCallback(() => {
    if (step) clearTask(guideKey(step.phase, step.key));
    setGuideTid(null);
  }, [step, guideKey]);
  const stepRel: Relevance = step?.phase === "wstg"
    ? (relMap.get(step.key) || { level: null, reason: "", hosts: [] })
    : { level: null, reason: "", hosts: [] };
  const STAGE_LABEL: Record<DriveStage, string> = {
    spawning: "spawning guide", "in-progress": "marked in-progress",
    streaming: "streaming", marked: "marked", error: "error — paused",
  };

  if (!steps.length) return <Panel><Empty>walkthrough not initialized</Empty></Panel>;

  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-4">
      {/* progress header */}
      <Panel>
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-[var(--color-ink)]">
            <span className="text-[var(--color-accent)]">◎</span> Guided engagement
          </div>
          <div className="min-w-[160px] flex-1">
            <div className="mb-0.5 flex items-center justify-between text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">
              <span>STRIDE threat model</span><span className="mono">{strideCovered}/{STRIDE_COLS.length}</span>
            </div>
            <CoverageBar done={strideCovered} total={STRIDE_COLS.length} height={6} />
          </div>
          <div className="min-w-[160px] flex-1">
            <div className="mb-0.5 flex items-center justify-between text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">
              <span>WSTG · {ws.wstg.length} tests</span><span className="mono">{wstgCovered}/{ws.wstg.length}</span>
            </div>
            <CoverageBar done={wstgCovered} total={ws.wstg.length} height={6} />
          </div>
          <span title={ws.wstg.some((w) => w.relevance)
            ? "jump to the highest-relevance test still untouched"
            : "jump to the next step that has not been worked"}>
            <Btn size="sm" variant="primary" onClick={jumpNextUncovered}>
              {ws.wstg.some((w) => w.relevance) ? "next by risk →" : "next uncovered →"}</Btn>
          </span>
          <button onClick={() => setAuto((v) => !v)} disabled={isDemo()} title="let Claude drive each uncovered step, mark it, and advance"
            className={`mono rounded border px-2 py-1 text-[11px] transition disabled:opacity-40 ${auto
              ? "border-[var(--color-accent)] bg-[var(--color-accent)]/10 text-[var(--color-accent)]"
              : "border-[var(--color-border-bright)] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)]"}`}>
            {auto ? "⏸ pause auto-drive" : "▶ auto-drive"}
          </button>
          <button onClick={() => setShowMap((v) => !v)}
            className="mono rounded border border-[var(--color-border-bright)] px-2 py-1 text-[11px] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)]">
            {showMap ? "hide map" : "all steps"}
          </button>
          <button onClick={() => setShowIntel((v) => !v)} title="program data + notes to decide with, while you work"
            className={`mono rounded border px-2 py-1 text-[11px] transition ${showIntel
              ? "border-[var(--color-accent)] bg-[var(--color-accent)]/10 text-[var(--color-accent)]"
              : "border-[var(--color-border-bright)] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)]"}`}>
            ◈ intel
          </button>
        </div>
        {auto && (
          <div className="mt-2 flex flex-wrap items-center gap-2 border-t border-[var(--color-accent)]/20 pt-2">
            <Dot color={driveInfo?.stage === "error" ? "var(--color-bad)" : "var(--color-accent)"} pulse={driveInfo?.stage !== "error"} />
            <span className="mono text-[10px]" style={{ color: driveInfo?.stage === "error" ? "var(--color-bad)" : "var(--color-accent)" }}>
              {driveInfo
                ? `auto-driving · step ${driveInfo.n}/${driveInfo.total} · ${driveInfo.label} · ${STAGE_LABEL[driveInfo.stage]}`
                : "auto-drive armed — starting…"}
            </span>
            <span className="text-[10px] text-[var(--color-ink-faint)]">
              Claude guides → marks in-progress → marks (done/finding/na) + notes → advances. Pauses on a finding, a step needing accounts/tools, a timeout, or a failure. Burp/Brave driving needs those services running.
            </span>
          </div>
        )}
        {showMap && <StepMap ws={ws} steps={steps} focus={clamped} working={workingIdx} isCovered={isCovered} onPick={setIdx} rel={relMap} />}
        {showIntel && <GuidedIntel ws={ws} onHost={setDrawer} relHosts={stepRel.hosts} />}
        <div className="mt-3 border-t border-[var(--color-border)] pt-3">
          <AutoNote title="engagement note"
            hint={strideCovered === STRIDE_COLS.length && wstgCovered === ws.wstg.length
              ? "coverage complete → auto-draft the engagement summary"
              : "jot a note while working, or auto-draft where the engagement stands"}
            storeKey={`autonote:prog:${ws.key}`}
            spawn={() => api.action<any>(`/api/workspaces/${enc}/autonote`)}
            onSave={async (text) => { const r = await api.action(`/api/workspaces/${enc}/note`, { text }); onChanged(); return r; }} />
        </div>
      </Panel>

      {/* step nav */}
      <div className="flex items-center justify-between gap-2">
        <button onClick={() => setIdx((i) => Math.max(0, i - 1))} disabled={clamped === 0}
          className="mono rounded border border-[var(--color-border-bright)] px-2.5 py-1 text-[11px] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)] disabled:opacity-40">
          ← prev
        </button>
        <span className="mono text-[11px] text-[var(--color-ink-faint)]">
          step {clamped + 1} / {steps.length} · {step.phase === "stride" ? "STRIDE" : "WSTG"}
        </span>
        <button onClick={() => setIdx((i) => Math.min(steps.length - 1, i + 1))} disabled={clamped === steps.length - 1}
          className="mono rounded border border-[var(--color-border-bright)] px-2.5 py-1 text-[11px] text-[var(--color-ink-dim)] hover:text-[var(--color-ink)] disabled:opacity-40">
          next →
        </button>
      </div>

      {step.phase === "stride"
        ? <StrideGuideStep ws={ws} cat={step.key} guideCat={ref?.stride?.[step.key]} onChanged={onChanged}
            onGuide={() => guide("stride", step.key)} canned={canned} guideTid={guideTid}
            guideSid={guideSid} onReply={setGuideTid} onJump={jumpToWstg} auto={auto}
            onDead={onGuideDead} onNext={jumpNextUncovered} active={focusActive} />
        : <WstgGuideStep ws={ws} item={wstgById.get(step.key)!} host={host} setHost={setHost}
            actions={hostActions} onTask={onTask} onChanged={onChanged}
            onGuide={() => guide("wstg", step.key, host)} canned={canned} guideTid={guideTid}
            guideSid={guideSid} onReply={setGuideTid} auto={auto}
            onDead={onGuideDead} onNext={jumpNextUncovered} active={focusActive} rel={stepRel} />}

      {drawer && <HostDrawer host={drawer} onClose={() => setDrawer(null)} onChanged={onChanged} />}
    </div>
  );
}

// compact "all steps" map — comprehensiveness made visible, nothing silently skipped.
// `working` is the index of the step actively being driven (pulsing accent ring).
function StepMap({ ws, steps, focus, working, isCovered, onPick, rel }:
  { ws: WorkspaceDetail; steps: GuideStep[]; focus: number; working: number;
    isCovered: (s: GuideStep) => boolean; onPick: (i: number) => void; rel: Map<string, Relevance> }) {
  const wstgGroups = useMemo(() => {
    const m = new Map<string, { cat: string; cat_name: string; items: { i: number; it: WstgItem }[] }>();
    steps.forEach((s, i) => {
      if (s.phase !== "wstg") return;
      const it = ws.wstg.find((w) => w.id === s.key)!;
      const g = m.get(it.category) || { cat: it.category, cat_name: it.cat_name, items: [] };
      g.items.push({ i, it }); m.set(it.category, g);
    });
    return Array.from(m.values());
  }, [steps, ws.wstg]);

  return (
    <div className="mt-3 space-y-2 border-t border-[var(--color-border)] pt-3">
      <div className="mono flex flex-wrap items-center gap-3 text-[9px] text-[var(--color-ink-faint)]">
        <span className="inline-flex items-center gap-1"><span className="h-2.5 w-3 rounded-sm border border-[var(--color-border)] ring-1 ring-[var(--color-accent)]/70" /> relevant to this surface</span>
        <span className="inline-flex items-center gap-1"><span className="h-2.5 w-3 rounded-sm border border-[var(--color-border)] opacity-40" /> likely N/A (verify before skipping)</span>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mono w-16 shrink-0 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">STRIDE</span>
        {steps.map((s, i) => s.phase === "stride" && (
          <button key={s.key} onClick={() => onPick(i)} title={i === working ? `${s.key} — working…` : s.key}
            className={`mono rounded border px-1.5 py-0.5 text-[10px] ${i === working ? "working-ring" : ""} ${i === focus ? "border-[var(--color-accent)] text-[var(--color-accent)]" : "border-[var(--color-border-bright)]"}`}
            style={{ color: i === focus ? undefined : wsc(isCovered(s) ? "done" : "todo") }}>
            {s.key}
          </button>
        ))}
      </div>
      {wstgGroups.map((g) => (
        <div key={g.cat} className="flex flex-wrap items-center gap-1">
          <span className="mono w-16 shrink-0 truncate text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]" title={g.cat_name}>{g.cat}</span>
          {g.items.map(({ i, it }) => {
            const r = rel.get(it.id);
            const hot = r?.level === "hot", cold = r?.level === "cold";
            return (
              <button key={it.id} onClick={() => onPick(i)}
                title={`${it.id} · ${it.name} — ${i === working ? "working…" : it.status}${hot ? ` · ⚡ relevant: ${r!.reason}` : cold ? ` · likely N/A: ${r!.reason}` : ""}`}
                className={`mono h-5 w-6 rounded border text-[9px] ${i === working ? "working-ring" : ""} ${hot ? "ring-1 ring-[var(--color-accent)]/70" : ""} ${cold ? "opacity-40" : ""} ${i === focus ? "border-[var(--color-accent)]" : "border-[var(--color-border)]"}`}
                style={{ color: wsc(it.status), background: `${wsc(it.status)}18` }}>
                {it.id.split("-")[2]}
              </button>
            );
          })}
        </div>
      ))}
    </div>
  );
}

// Distil a short, human summary from a guide task's full text for the recorded trace:
// prefer the STEP-RESULT sentinel; else the first substantive line.
function guideSummary(text: string): string {
  const { summary } = parseStepResult(text);
  if (summary) return summary;
  for (const raw of text.split("\n")) {
    const l = raw.replace(/^[#>*\-\s]+/, "").trim();
    if (l.length > 8) return l.slice(0, 240);
  }
  return "";
}

// Live program intel for decision-making WHILE working a guided step: findings, top hosts (with
// their worked-knowledge note counts), and program notes — all clickable through to the host
// drawer (full data + host_notes + inline tools). Reflects the live workspace state.
function GuidedIntel({ ws, onHost, relHosts = [] }:
  { ws: WorkspaceDetail; onHost: (h: string) => void; relHosts?: string[] }) {
  const relSet = useMemo(() => new Set(relHosts), [relHosts]);
  // relevant-to-this-step hosts float to the top and get an ⚡ marker; then by score
  const hosts = useMemo(
    () => [...ws.hosts].sort((a: any, b: any) => {
      const d = (relSet.has(b.host) ? 1 : 0) - (relSet.has(a.host) ? 1 : 0);
      return d !== 0 ? d : (b.triage_score ?? 0) - (a.triage_score ?? 0);
    }).slice(0, 12),
    [ws.hosts, relSet]);
  const cell = "rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)] p-2.5";
  const hdr = "mb-1.5 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-[var(--color-ink-dim)]";
  const { size: listH, onGripDown } = useResizable({
    axis: "y", storageKey: "recon.guidedintel.h", initial: 220,
    min: 100, max: () => Math.round(window.innerHeight * 0.7), growTowardPointer: true,
  });
  const listCls = "space-y-1 overflow-auto";
  return (
    <div className="mt-3 border-t border-[var(--color-border)] pt-3">
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
      <div className={cell}>
        <div className={hdr}><span>findings</span><Badge color="var(--color-accent)">{ws.findings.length}</Badge></div>
        {!ws.findings.length ? <div className="px-1 py-2 text-[10px] text-[var(--color-ink-faint)]">none yet</div> : (
          <div className={listCls} style={{ height: listH }}>
            {ws.findings.map((f) => (
              <div key={f.id} className="flex items-center gap-1.5 rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1">
                <Badge color={stateColor[f.state] || "var(--color-ink-dim)"} filled>{f.state}</Badge>
                <button onClick={() => onHost(f.host)} title={f.host}
                  className="mono min-w-0 flex-1 truncate text-left text-[10px] text-[var(--color-ink)] hover:text-[var(--color-accent)]">{f.host}</button>
                {f.vuln_class && <Badge color={classColor[f.vuln_class] || "var(--color-ink-dim)"}>{f.vuln_class}</Badge>}
                {f.ai_verdict && <Badge color={verdictColor[f.ai_verdict] || "var(--color-ink-dim)"}>{f.ai_verdict}</Badge>}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className={cell}>
        <div className={hdr}><span>hosts · top</span><Badge>{ws.hosts.length}</Badge></div>
        {!hosts.length ? <div className="px-1 py-2 text-[10px] text-[var(--color-ink-faint)]">no hosts</div> : (
          <div className={listCls} style={{ height: listH }}>
            {hosts.map((h: WsHost) => {
              const relevant = relSet.has(h.host);
              return (
              <button key={h.host} onClick={() => onHost(h.host)} title={h.host}
                className={`flex w-full items-center gap-1.5 rounded border bg-[var(--color-panel-2)] px-2 py-1 text-left hover:border-[var(--color-accent)] ${relevant ? "border-[var(--color-accent)]/60 ring-1 ring-[var(--color-accent)]/40" : "border-[var(--color-border)]"}`}>
                {relevant && <span className="text-[10px] text-[var(--color-accent)]" title="relevant to the current step">⚡</span>}
                {h.triage_priority && <Badge color={priorityColor[h.triage_priority] || "var(--color-ink-dim)"}>{h.triage_priority}</Badge>}
                <span className="mono min-w-0 flex-1 truncate text-[10px] text-[var(--color-ink)]">{h.host}</span>
                {h.triage_true_fresh && <Badge color="var(--color-accent)">fresh</Badge>}
                {h.triage_kev_match && <Badge color="var(--color-bad)">kev</Badge>}
                {h.js_secret_hit && <Badge color="var(--color-warn)">sec</Badge>}
                {!!h.host_notes_count && <Badge>📝{h.host_notes_count}</Badge>}
              </button>
              );
            })}
          </div>
        )}
      </div>

      <div className={cell}>
        <div className={hdr}><span>program notes</span><Badge>{ws.notes.length}</Badge></div>
        {!ws.notes.length ? <div className="px-1 py-2 text-[10px] text-[var(--color-ink-faint)]">no notes yet</div> : (
          <div className={listCls} style={{ height: listH }}>
            {ws.notes.map((n, i) => (
              <div key={i} className="rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1">
                <div className="text-[9px] text-[var(--color-ink-faint)]">{fmtAgo(n.ts)}</div>
                <div className="text-[10px] text-[var(--color-ink)]">{n.text}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
    {/* drag grip — resize all three intel lists together */}
    <div onPointerDown={onGripDown} title="drag to resize"
      className="group mt-1 flex h-2.5 cursor-ns-resize items-center justify-center">
      <span className="h-0.5 w-12 rounded-full bg-[var(--color-border-bright)] transition group-hover:bg-[var(--color-accent)]" />
    </div>
    </div>
  );
}

// --- step card: what we FOUND / what we RECORD / what to PURSUE ---------------
// The stream above is the reasoning; this is the part you act on. Parsed server-side so the lane
// ids are validated against the same table the runner uses.
type StepCardT = {
  found: { what: string; evidence: string; why: string; technique?: string }[];
  record: { status: string; note: string };
  pursue: { label: string; why: string; priority: string; action: string | null; target: string | null; cmd: string }[];
};

const PRI_COLOR: Record<string, string> = {
  high: "var(--color-bad)", medium: "var(--color-warn)", low: "var(--color-ink-faint)",
};

function StepCard({ wsKey, wid, text, onTask, onChanged }:
  { wsKey: string; wid?: string | null; text: string;
    onTask?: (tid: number) => void; onChanged?: () => void }) {
  const toast = useToast();
  const enc = encodeURIComponent(wsKey);
  const [card, setCard] = useState<StepCardT | null>(null);
  const [note, setNote] = useState("");
  const [status, setStatus] = useState("in-progress");
  const [saved, setSaved] = useState(false);
  const [picked, setPicked] = useState<Record<number, boolean>>({});
  const [openCmd, setOpenCmd] = useState<Record<number, boolean>>({});
  const [logged, setLogged] = useState<Record<number, boolean>>({});

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        // `wid` makes the backend persist the evidence onto the item, so the step keeps what it
        // found once this component unmounts.
        const r = await api.action<{ card: StepCardT | null }>(`/api/workspaces/${enc}/step-card`, { text, wid });
        if (!alive || !r.card) return;
        setCard(r.card);
        setNote(r.card.record.note || "");
        // `manual` is a real outcome but not a checklist status — it means the operator still owes
        // a step, which is exactly in-progress.
        const s = r.card.record.status;
        setStatus(WSTG_STATUSES.includes(s) ? s : s === "manual" ? "in-progress" : "in-progress");
      } catch { /* no card — the stream alone still stands */ }
    })();
    return () => { alive = false; };
  }, [text, enc]);

  if (!card) return null;

  const isStride = !!wid && wid.length === 1;   // S/T/R/I/D/E vs a WSTG-XXXX-NN id

  const saveRecord = async () => {
    try {
      if (wid && !isStride) await api.action(`/api/workspaces/${enc}/wstg`, { id: wid, status, note });
      else await api.action(`/api/workspaces/${enc}/note`, { text: note });
      setSaved(true);
      toast("ok", wid && !isStride ? `${wid} → ${status}, note recorded` : "note recorded");
      onChanged?.();
    } catch (e: any) { toast("err", e.message); }
  };

  // On a STRIDE step the findings ARE the threats — logging them to the board is the whole output
  // of the step. Without this the category kept reading "0 threats" after being worked.
  const addThreat = async (f: { what: string; why: string; evidence: string }, i: number) => {
    if (!isStride) return;
    try {
      await api.action(`/api/workspaces/${enc}/stride`, {
        cat: wid, threat: f.what,
        note: [f.why, f.evidence].filter(Boolean).join(" — "),
      });
      setLogged((s) => ({ ...s, [i]: true }));
      toast("ok", `logged to ${wid}`);
      onChanged?.();
    } catch (e: any) { toast("err", e.message); }
  };

  const run = async (p: StepCardT["pursue"][number]) => {
    if (!p.action || !wid) return;
    try {
      const t = await api.action<any>(`/api/workspaces/${enc}/action`, { id: wid, action: p.action, target: p.target });
      const tid = t.task_id ?? t.id;
      if (tid != null) onTask?.(tid);
      toast("ok", `running: ${t.cmd || p.action}`);
    } catch (e: any) { toast("err", e.message); }
  };

  // Picking parks the lead in the queue and deliberately does NOT navigate or run: the whole
  // point is that the STRIDE/WSTG walk keeps going and the lead is not lost.
  const pick = async (p: StepCardT["pursue"][number], i: number) => {
    try {
      const r = await api.action<any>(`/api/workspaces/${enc}/followup`, { wid: wid || null, item: p });
      setPicked((s) => ({ ...s, [i]: true }));
      toast("ok", r?.duplicate ? "already on the to-do list" : "added to the to-do list");
      onChanged?.();
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="mt-2 space-y-2">
      {card.found.length > 0 && (
        <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2.5">
          <div className="mb-1.5 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">what we found</div>
          <div className="space-y-1.5">
            {card.found.map((f, i) => (
              <div key={i} className="flex items-start gap-2 text-[11px]">
                <div className="min-w-0 flex-1">
                  <div className="text-[var(--color-ink)]">{f.what}</div>
                  {f.evidence && <div className="mono break-all text-[10px] text-[var(--color-accent)]">{f.evidence}</div>}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {f.why && <span className="text-[10px] text-[var(--color-ink-faint)]">{f.why}</span>}
                    {f.technique && (
                      <span className="mono rounded border border-[var(--color-border)] px-1 py-0.5 text-[9px] text-[var(--color-ink-faint)]"
                        title="how this was established">via {f.technique}</span>
                    )}
                  </div>
                </div>
                {isStride && (
                  <button onClick={() => addThreat(f, i)} disabled={logged[i]}
                    title={`log as a ${wid} threat on the STRIDE board`}
                    className={`mono shrink-0 rounded border px-2 py-0.5 text-[10px] ${logged[i]
                      ? "border-[var(--color-good)]/50 text-[var(--color-good)]"
                      : "border-[var(--color-good)]/60 text-[var(--color-good)] hover:bg-[var(--color-good)]/10"}`}>
                    {logged[i] ? "✓ logged" : "＋ log threat"}
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2.5">
        <div className="mb-1.5 flex items-center gap-2">
          <span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">what we record</span>
          {saved && <Badge color="var(--color-good)">saved</Badge>}
        </div>
        <textarea value={note} onChange={(e) => { setNote(e.target.value); setSaved(false); }} rows={3}
          className="mono w-full rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
        <div className="mt-1.5 flex flex-wrap items-center gap-2">
          {wid && (
            <select value={status} onChange={(e) => { setStatus(e.target.value); setSaved(false); }}
              className="mono rounded border px-2 py-1 text-[11px] outline-none"
              style={{ borderColor: `${wsc(status)}66`, color: wsc(status), background: `${wsc(status)}12` }}>
              {WSTG_STATUSES.map((s) => <option key={s} value={s} style={{ background: "var(--color-panel)", color: "var(--color-ink)" }}>{s}</option>)}
            </select>
          )}
          <Btn size="sm" variant="primary" onClick={saveRecord} disabled={!note.trim()}>
            {wid ? "save note + status" : "save note"}
          </Btn>
          <span className="text-[10px] text-[var(--color-ink-faint)]">nothing is written until you save</span>
        </div>
      </div>

      {card.pursue.length > 0 && (
        <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2.5">
          <div className="mb-1.5">
            <div className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">what to pursue next</div>
            <div className="mt-0.5 text-[10px] leading-snug text-[var(--color-ink-faint)]">
              <span className="text-[var(--color-good)]">to-do</span> saves it to this program's list so you do not
              lose it — nothing runs. <span className="text-[var(--color-accent)]">run</span> executes the lane
              right now. Either way you stay on this step.
            </div>
          </div>
          <div className="space-y-1">
            {card.pursue.map((p, i) => {
              const top = i === 0;   // already priority-sorted server-side
              return (
              <div key={i}
                className={`rounded-md border-l-2 py-1.5 pl-2.5 pr-2 ${top && !picked[i]
                  ? "border-[var(--color-border)] bg-[var(--color-accent)]/[0.06]"
                  : "border-[var(--color-border)] bg-transparent"}`}
                style={{ borderLeftColor: PRI_COLOR[p.priority] }}>
                <div className="flex flex-wrap items-start gap-x-2 gap-y-1">
                  <div className="min-w-[220px] flex-1">
                    <div className="flex items-baseline gap-1.5">
                      {top && !picked[i] && (
                        <span className="shrink-0 text-[9px] uppercase tracking-wider text-[var(--color-accent)]">start here</span>
                      )}
                      <span className="text-[11px] leading-snug text-[var(--color-ink)]">{p.label}</span>
                    </div>
                    {p.why && <div className="mt-0.5 text-[10px] leading-snug text-[var(--color-ink-faint)]">{p.why}</div>}
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <button onClick={() => pick(p, i)} disabled={picked[i]}
                      title="add to this program's to-do list — nothing runs, you stay on this step"
                      className={`mono rounded border px-2 py-0.5 text-[10px] ${picked[i]
                        ? "border-[var(--color-good)]/50 bg-[var(--color-good)]/10 text-[var(--color-good)]"
                        : "border-[var(--color-good)]/60 text-[var(--color-good)] hover:bg-[var(--color-good)]/10"}`}>
                      {picked[i] ? "✓ on to-do" : "＋ to-do"}
                    </button>
                    {p.action && wid && (
                      <button onClick={() => run(p)} title={`run now: ${p.action} ${p.target || ""}`}
                        className="mono rounded border border-[var(--color-border-bright)] px-2 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">
                        ▸ run
                      </button>
                    )}
                    {p.cmd && (
                      <button onClick={() => setOpenCmd((s) => ({ ...s, [i]: !s[i] }))}
                        title="show the exact command"
                        className="mono rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-ink-dim)]">
                        {openCmd[i] ? "⌃" : "⌄"} cmd
                      </button>
                    )}
                  </div>
                </div>
                {p.cmd && openCmd[i] && (
                  <div className="mt-1 flex items-start gap-1.5">
                    <div className="mono min-w-0 flex-1 whitespace-pre-wrap break-all rounded bg-[var(--color-panel)] px-1.5 py-1 text-[10px] leading-relaxed text-[var(--color-ink-dim)]">{p.cmd}</div>
                    <button onClick={() => { navigator.clipboard?.writeText(p.cmd); toast("ok", "copied"); }}
                      className="mono shrink-0 rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-ink-dim)]">copy</button>
                  </div>
                )}
              </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

function GuideBox({ canned, tid, onComplete, onDead, wsKey, wid, onTask, onChanged, sid, onReply }:
  { canned: string | null; tid: number | null;
    onComplete?: (text: string, tid: number) => void; onDead?: () => void;
    wsKey?: string; wid?: string | null; onTask?: (tid: number) => void; onChanged?: () => void;
    sid?: string | null; onReply?: (tid: number) => void }) {
  const [done, setDone] = useState<string | null>(null);
  // Drop the previous step's card the moment the step changes. Without this the card is sticky:
  // GuideBox keeps its position in the tree across steps, so a finished WSTG card would render
  // over the next step (including a STRIDE category it has nothing to do with).
  useEffect(() => { setDone(null); }, [tid, wid]);
  // Capture the finished text for the card REGARDLESS of onComplete — auto-drive passes no
  // onComplete, and the card is the whole point of running the step.
  const complete = (text: string, t: number) => { setDone(text); onComplete?.(text, t); };
  if (canned != null) {
    return (
      <div className="mt-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-accent)]/5 p-3">
        <div className="mb-1 flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-[var(--color-accent)]">
          <span>◎</span> Claude guidance <span className="text-[var(--color-ink-faint)]">(demo · canned)</span>
        </div>
        <div className="mono whitespace-pre-wrap text-[11px] leading-relaxed text-[var(--color-ink-dim)]">{canned}</div>
      </div>
    );
  }
  if (tid != null) return (
    <>
      <GuideStream tid={tid} onComplete={complete} onDead={onDead} />
      {done && wsKey && (
        <StepCard wsKey={wsKey} wid={wid} text={done} onTask={onTask} onChanged={onChanged} />
      )}
      {sid && onReply && <GuideReply sid={sid} onReply={onReply} />}
    </>
  );
  return null;
}

// Reply into the step's OWN Claude session. Without this a step is a monologue: it hands back a
// plan and the operator has no way to say "account A exists now", "that host 403s", "continue with
// the swap" — the state of the engagement can never reach the thing directing it.
function GuideReply({ sid, onReply }: { sid: string; onReply: (tid: number) => void }) {
  const toast = useToast();
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async () => {
    const text = msg.trim();
    if (!text || busy) return;
    setBusy(true);
    try {
      const t = await api.action<{ id: number }>("/api/claude/message", { session_id: sid, message: text });
      setMsg("");
      onReply(t.id);          // stream the continuation in place of the previous turn
    } catch (e: any) { toast("err", e.message); }
    finally { setBusy(false); }
  };
  return (
    <div className="mt-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2">
      <div className="mb-1 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">
        reply to this step — it keeps the same session
      </div>
      <div className="flex items-end gap-1.5">
        <textarea value={msg} onChange={(e) => setMsg(e.target.value)} rows={2}
          onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); send(); } }}
          placeholder="e.g. account A is created and verified — continue with the 2-account swap"
          className="mono min-w-0 flex-1 rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
        <Btn size="sm" variant="primary" onClick={send} disabled={busy || !msg.trim()}>
          {busy ? "…" : "send"}
        </Btn>
      </div>
      <div className="mt-1 text-[10px] text-[var(--color-ink-faint)]">⌘/ctrl+enter to send</div>
    </div>
  );
}

function StrideGuideStep({ ws, cat, guideCat, onChanged, onGuide, canned, guideTid, guideSid, onReply, onJump, auto, onDead, onNext, active }:
  { ws: WorkspaceDetail; cat: string; guideCat?: { name: string; prompt: string; examples: string[] };
    onChanged: () => void; onGuide: () => void; canned: string | null; guideTid: number | null;
    guideSid?: string | null; onReply?: (tid: number) => void; onJump?: (wid: string) => void;
    auto: boolean; onDead?: () => void; onNext: () => void; active?: boolean }) {
  const toast = useToast();
  const [val, setVal] = useState("");
  const threats = ws.stride[cat as keyof StrideBoardT] || [];
  // `text` lets a finding from the last run be logged straight to the board; no arg = the input box.
  const add = async (text?: string) => {
    const threat = (text ?? val).trim();
    if (!threat) return;
    try {
      await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride`, { cat, threat });
      if (!text) setVal("");
      toast("ok", "threat added"); onChanged();
    } catch (e: any) { toast("err", e.message); }
  };
  const del = async (t: StrideThreat) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride/delete`, { cat, id: t.id }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  // Manual "Guide me" leaves a trace: when the guidance stream finishes, record its summary as a
  // threat for this category (auto-drive already records its own, so only for the manual path).
  const recordGuide = async (text: string, tid: number) => {
    if (!claimDone(tid)) return;          // reconnecting to a finished task must not re-record
    const s = guideSummary(text);
    if (!s) return;
    if (threats.some((t) => t.threat.includes(s.slice(0, 40)))) return;   // don't duplicate
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride`,
      { cat, threat: `[guide] ${s}`.slice(0, 500) }); onChanged(); }
    catch { /* non-fatal — the guidance still streamed */ }
  };
  const label = STRIDE_COLS.find((c) => c.cat === cat)?.label || guideCat?.name || cat;
  return (
    <Panel className={active ? "working-ring" : ""}
      title={<span className="flex items-center gap-2"><span className="mono text-[var(--color-accent)]">{cat}</span>{label}<Badge>STRIDE</Badge>{active && <span className="mono text-[10px] text-[var(--color-accent)]">● working…</span>}</span>}
      right={<Badge>{threats.length} threats</Badge>}>
      {guideCat && (
        <>
          <p className="text-[12px] leading-relaxed text-[var(--color-ink-dim)]">{guideCat.prompt}</p>
          {guideCat.examples?.length > 0 && (
            <ul className="mt-2 space-y-1">
              {guideCat.examples.map((e, i) => (
                <li key={i} className="flex gap-2 text-[11px] text-[var(--color-ink-faint)]">
                  <span className="text-[var(--color-accent)]">▹</span><span>{e}</span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Btn size="sm" variant="primary" onClick={onGuide}>◎ Guide me (Claude)</Btn>
        <span className="text-[10px] text-[var(--color-ink-faint)]">program-specific threats for this category → streams below</span>
      </div>
      <GuideBox canned={canned} tid={guideTid} onComplete={auto ? undefined : recordGuide} onDead={onDead}
        wsKey={ws.key} wid={cat} onChanged={onChanged} sid={guideSid} onReply={onReply} />

      {/* What this category's last run found — so a worked category is never blank on return. */}
      {guideTid == null && ws.stride_cards?.[cat]?.found?.length ? (
        <div className="mt-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2.5">
          <div className="mb-1.5 flex flex-wrap items-center gap-2">
            <span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">from the last run</span>
            {ws.stride_cards[cat].at && <span className="text-[10px] text-[var(--color-ink-faint)]">{fmtAgo(ws.stride_cards[cat].at!)}</span>}
          </div>
          <div className="space-y-1">
            {ws.stride_cards[cat].found.map((f, i) => (
              <div key={i} className="flex items-start gap-2 text-[11px]">
                <div className="min-w-0 flex-1">
                  <div className="text-[var(--color-ink-dim)]">{f.what}</div>
                  {f.evidence && <div className="mono break-all text-[10px] text-[var(--color-accent)]">{f.evidence}</div>}
                </div>
                <button onClick={() => add(f.what)} title={`log as a ${cat} threat`}
                  className="mono shrink-0 rounded border border-[var(--color-good)]/60 px-2 py-0.5 text-[10px] text-[var(--color-good)] hover:bg-[var(--color-good)]/10">
                  ＋ log threat
                </button>
              </div>
            ))}
          </div>
        </div>
      ) : null}
      <div className="mt-3 space-y-1">
        {threats.map((t, i) => (
          <div key={t.id || i} className="group flex items-start gap-1.5 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1.5">
            <span className="mt-0.5 h-2 w-2 shrink-0 rounded-full" style={{ background: wsc(t.status) }} />
            <div className="min-w-0 flex-1">
              <span className="text-[11px] text-[var(--color-ink)]">{t.threat}</span>
              {!!(t.wstg && t.wstg.length) && (
                <div className="mt-1 flex flex-wrap items-center gap-1">
                  <span className="text-[9px] uppercase tracking-wider text-[var(--color-ink-faint)]">confirm with</span>
                  {t.wstg!.map((w) => (
                    <button key={w} onClick={() => onJump?.(w)} title={`go to ${w}`}
                      className="mono rounded border border-[var(--color-border-bright)] px-1 py-0.5 text-[9px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">
                      {w}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <button onClick={() => del(t)} title="delete threat"
              className="shrink-0 rounded px-1 text-[11px] text-[var(--color-ink-faint)] opacity-0 transition hover:text-[var(--color-bad)] group-hover:opacity-100">✕</button>
          </div>
        ))}
        {!threats.length && <div className="px-1 py-1 text-[10px] text-[var(--color-ink-faint)]">no threats logged for this category yet</div>}
      </div>
      <div className="mt-2 flex items-center gap-2">
        <input value={val} onChange={(e) => setVal(e.target.value)} onKeyDown={(e) => e.key === "Enter" && add()}
          placeholder="+ add a concrete threat for this category…"
          className="mono flex-1 rounded border border-[var(--color-border-bright)] bg-[var(--color-panel-2)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
        <Btn size="sm" onClick={add}>add</Btn>
        <Btn size="sm" variant="primary" onClick={onNext}>next →</Btn>
      </div>
    </Panel>
  );
}

// alternate outcomes; the primary "done · next" CTA handles the common finish path
const GUIDE_STATUSES = ["finding", "na", "in-progress"];

function WstgGuideStep({ ws, item, host, setHost, actions, onTask, onChanged, onGuide, canned, guideTid, guideSid, onReply, auto, onDead, onNext, active, rel }:
  { ws: WorkspaceDetail; item: WstgItem; host: string; setHost: (h: string) => void;
    actions: any[]; onTask: (tid: number) => void; onChanged: () => void;
    onGuide: () => void; canned: string | null; guideTid: number | null;
    guideSid?: string | null; onReply?: (tid: number) => void; auto: boolean;
    onDead?: () => void; onNext: () => void; active?: boolean; rel?: Relevance }) {
  const toast = useToast();
  const [note, setNote] = useState(item.note || "");
  useEffect(() => { setNote(item.note || ""); }, [item.id]);
  const post = async (status: string) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/wstg`, { id: item.id, status, note }); toast("ok", `${item.id} → ${status}`); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  const mark = async (status: string) => { await post(status); onNext(); };
  // Manual "Guide me" leaves a trace: when the guidance stream finishes, capture its summary as the
  // step note (persisted, in-progress) so it survives even without a status click — unless the
  // operator already wrote their own note, or it's a placeholder. Auto-drive records its own.
  const recordGuide = async (text: string, tid: number) => {
    if (!claimDone(tid)) return;          // reconnecting to a finished task must not re-record
    const s = guideSummary(text);
    if (!s) return;
    const cur = note.trim();
    const isOwn = cur && cur !== (item.note || "").trim() && !/^\[(guide|auto-drive)\b/.test(cur);
    if (isOwn) return;                                   // don't clobber the operator's own note
    const filled = `[guide] ${s}`.slice(0, 1900);
    setNote(filled);
    try {
      const st = item.status === "todo" ? "in-progress" : item.status;
      await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/wstg`, { id: item.id, status: st, note: filled });
      onChanged();
    } catch { /* non-fatal — the guidance still streamed */ }
  };

  return (
    <Panel className={active ? "working-ring" : ""}
      title={<span className="flex items-center gap-2"><span className="mono text-[var(--color-ink-faint)]">{item.id}</span>{item.name}{active && <span className="mono text-[10px] text-[var(--color-accent)]">● working…</span>}</span>}
      right={<div className="flex items-center gap-2"><Badge>{item.cat_name}</Badge><Badge color={wsc(item.status)} filled>{item.status}</Badge></div>}>
      {/* surface-aware relevance banner: focus the relevant, flag the likely-N/A (never auto-marked) */}
      {rel?.level === "hot" && (
        <div className="mb-2 flex flex-wrap items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-accent)]/10 px-2.5 py-1.5 text-[11px] text-[var(--color-accent)]">
          <span className="font-semibold">⚡ Relevant here</span>
          <span className="text-[var(--color-ink-dim)]">{rel.reason}</span>
          {rel.hosts.length > 0 && (
            <span className="mono text-[10px] text-[var(--color-ink-faint)]">
              {rel.hosts.length} matching host{rel.hosts.length > 1 ? "s" : ""} — {rel.hosts.slice(0, 2).join(", ")}{rel.hosts.length > 2 ? "…" : ""}
            </span>
          )}
          {rel.hosts[0] && host !== rel.hosts[0] && (
            <button onClick={() => setHost(rel.hosts[0])}
              className="mono rounded border border-[var(--color-accent)]/50 px-1.5 py-0.5 text-[10px] hover:bg-[var(--color-accent)]/15">use {rel.hosts[0].length > 22 ? rel.hosts[0].slice(0, 22) + "…" : rel.hosts[0]} →</button>
          )}
        </div>
      )}
      {rel?.level === "cold" && (
        <div className="mb-2 flex flex-wrap items-center gap-2 rounded-md border border-[var(--color-warn)]/30 bg-[var(--color-warn)]/8 px-2.5 py-1.5 text-[11px] text-[var(--color-ink-dim)]">
          <span className="font-semibold text-[var(--color-warn)]">likely N/A</span>
          <span>{rel.reason} — verify before skipping.</span>
          <button onClick={() => mark("na")} title={`mark ${item.id} N/A and advance`}
            className="mono rounded border border-[var(--color-warn)]/50 px-1.5 py-0.5 text-[10px] text-[var(--color-warn)] hover:bg-[var(--color-warn)]/15">mark N/A →</button>
        </div>
      )}
      {/* static reference — always shown so nothing is glossed over */}
      <div className="space-y-2">
        {item.objective && (
          <div><span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">objective</span>
            <p className="text-[12px] leading-relaxed text-[var(--color-ink)]">{item.objective}</p></div>
        )}
        {item.how_to && (
          <div><span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">how to test</span>
            <p className="text-[12px] leading-relaxed text-[var(--color-ink-dim)]">{item.how_to}</p></div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          {item.tools && item.tools.split(",").map((t, i) => (
            <span key={i} className="mono rounded border border-[var(--color-border-bright)] bg-[var(--color-panel-2)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)]">{t.trim()}</span>
          ))}
          {item.wstg_url && (
            <a href={item.wstg_url} target="_blank" rel="noreferrer"
              className="mono text-[10px] text-[var(--color-accent)] hover:underline">WSTG ↗</a>
          )}
        </div>
      </div>

      {/* AI guidance */}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[var(--color-border)] pt-3">
        <Btn size="sm" variant="primary" onClick={onGuide}>◎ Guide me (Claude)</Btn>
        <span className="text-[10px] text-[var(--color-ink-faint)]">comprehensive, program-specific steps for this test → streams below</span>
      </div>
      <GuideBox canned={canned} tid={guideTid} onComplete={auto ? undefined : recordGuide} onDead={onDead}
        wsKey={ws.key} wid={item.id} onTask={onTask} onChanged={onChanged} sid={guideSid} onReply={onReply} />

      {/* What the LAST run of this step found — shown when there is no live stream, so returning
          to a test does not require re-running it (and re-spending the tokens) to see the evidence. */}
      {guideTid == null && item.card && (item.card.found?.length || item.card.pursue?.length) ? (
        <PersistedCard ws={ws} item={item} onTask={onTask} onChanged={onChanged} />
      ) : null}

      {/* inline testing on a chosen host */}
      <div className="mt-3 border-t border-[var(--color-border)] pt-3">
        <div className="mb-1.5 flex flex-wrap items-center gap-2">
          <span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">run on host · VPN-gated</span>
          <select value={host} onChange={(e) => setHost(e.target.value)}
            className="mono max-w-[260px] rounded border border-[var(--color-border-bright)] bg-[var(--color-panel-2)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]">
            <option value="">— pick a host —</option>
            {ws.hosts.map((h) => <option key={h.host} value={h.host} style={{ background: "var(--color-panel)" }}>{h.host}</option>)}
          </select>
        </div>
        {host
          ? <LeadActions host={host} vulnClass={null} actions={actions} onTask={onTask} onChanged={onChanged} />
          : <div className="text-[10px] text-[var(--color-ink-faint)]">pick a host to run the relevant tools without leaving this step</div>}
      </div>

      {/* status + advance */}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[var(--color-border)] pt-3">
        <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="note / evidence…"
          onKeyDown={(e) => e.key === "Enter" && post(item.status)}
          className="mono min-w-[180px] flex-1 rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
        {GUIDE_STATUSES.map((s) => (
          <button key={s} onClick={() => mark(s)} title={`mark ${item.id} ${s} and advance`}
            className="mono rounded border px-2 py-1 text-[11px] transition"
            style={{ borderColor: `${wsc(s)}66`, color: wsc(s), background: `${wsc(s)}12` }}>
            {s === "in-progress" ? "wip" : s}
          </button>
        ))}
        <Btn size="sm" variant="primary" onClick={() => mark("done")}>✓ done · next →</Btn>
      </div>
    </Panel>
  );
}

// --- WSTG tab: OWASP checklist grouped by category ---------------------------
function WstgTab({ ws, onChanged, onGoToStep, onTask }:
  { ws: WorkspaceDetail; onChanged: () => void; onGoToStep: (phase: "wstg", id: string) => void;
    onTask: (tid: number) => void }) {
  const toast = useToast();
  const enc = encodeURIComponent(ws.key);
  // Runnable lanes per test, with the generated targets already bound server-side.
  const { data: acts } = useFetch<{ actions: Record<string, WstgAction[]> }>(
    `/api/workspaces/${enc}/actions`, [ws.key, ws.wstg]);
  const groups = useMemo(() => {
    const m = new Map<string, { cat: string; cat_name: string; items: WstgItem[] }>();
    for (const it of ws.wstg) {
      const g = m.get(it.category) || { cat: it.category, cat_name: it.cat_name, items: [] };
      g.items.push(it); m.set(it.category, g);
    }
    return Array.from(m.values());
  }, [ws.wstg]);
  const ranked = ws.wstg.filter((w) => w.relevance).length;

  const post = async (body: { id: string; status: string; note?: string }) => {
    try { await api.action(`/api/workspaces/${enc}/wstg`, body); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  // The backend rebuilds the argv from (test id, action id) — we only ever send identifiers.
  const run = async (id: string, action: string, target: string | null) => {
    try {
      const t = await api.action<any>(`/api/workspaces/${enc}/action`, { id, action, target });
      const tid = t.task_id ?? t.id;
      if (tid != null) onTask(tid);
      toast("ok", `running: ${t.cmd || action}`);
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-4">
      <Panel title="threat model · derived from the real surface"
        right={ranked
          ? <Badge color="var(--color-good)">{ranked}/{ws.wstg.length} ranked</Badge>
          : <Badge color="var(--color-warn)">generic seed</Badge>}>
        <div className="mb-2 text-[11px] text-[var(--color-ink-dim)]">
          Derives the STRIDE threats and ranks every WSTG test against <em>this</em> program&apos;s
          in-scope hosts, tech, jsintel endpoints and worked-knowledge — instead of walking the
          generic checklist. Review the draft before applying; tests you have already worked are
          never re-decided.
        </div>
        <AutoNote title="generated model" rows={12} storeKey={`model:${ws.key}`}
          hint="review the JSON, then apply — settled items keep their verdict"
          spawn={() => api.action<any>(`/api/workspaces/${enc}/generate`)}
          onSave={async (text) => {
            const r: any = await api.action(`/api/workspaces/${enc}/model`, { text });
            const a = r?.applied;
            if (a) toast("ok", `+${a.stride_added} STRIDE · ${a.wstg_ranked} ranked · ${a.wstg_na} auto-na`);
            onChanged();
            return r;
          }} />
      </Panel>

      <FollowupQueue ws={ws} onChanged={onChanged} onTask={onTask} onGoToStep={onGoToStep} />

      {groups.map((g) => {
        const done = g.items.filter((i) => i.status === "done").length;
        return (
          <Panel key={g.cat}
            title={<span className="flex items-center gap-2"><span className="mono text-[var(--color-ink-faint)]">{g.cat}</span>{g.cat_name}</span>}
            right={<div className="w-40"><CoverageBar done={done} total={g.items.length} label /></div>}>
            <div className="space-y-1">
              {g.items.map((it) => (
                <WstgRow key={it.id} it={it} onPost={post} onGuide={() => onGoToStep("wstg", it.id)}
                  actions={acts?.actions?.[it.id] || []} onRun={run} />
              ))}
            </div>
          </Panel>
        );
      })}
      {!groups.length && <Panel><Empty>WSTG checklist not initialized</Empty></Panel>}
    </div>
  );
}

// default note stamped when a step is worked with no note typed — so working ALWAYS leaves a trace
const WSTG_DEFAULT_NOTE: Record<string, string> = {
  done: "reviewed — no issue", finding: "flagged as a finding", na: "not applicable to this surface",
  "in-progress": "in progress",
};
// --- evidence board: what each stage actually turned up ----------------------
// Every stage's findings in one place, read from the evidence persisted on each item. Answers
// "what has this program given us so far" without opening 97 tests one by one.
function StageFindings({ ws, onGoToStep }:
  { ws: WorkspaceDetail; onGoToStep: (phase: "wstg", id: string) => void }) {
  const stages = useMemo(() => {
    const out: { id: string; name: string; cat: string; status: string;
                 found: { what: string; evidence: string; why: string; technique?: string }[]; at?: string }[] = [];
    for (const w of ws.wstg) {
      const f = w.card?.found || [];
      if (f.length) out.push({ id: w.id, name: w.name, cat: w.category, status: w.status, found: f, at: w.card?.at });
    }
    return out;
  }, [ws.wstg]);
  const threats = (["S", "T", "R", "I", "D", "E"] as const)
    .flatMap((c) => (ws.stride?.[c] || []).map((t) => ({ cat: c, ...t })));
  const totalEvidence = stages.reduce((n, s) => n + s.found.length, 0);

  if (!stages.length && !threats.length) {
    return (
      <Panel title="what each stage found">
        <Empty>nothing yet — model the threats, then work a test; evidence lands here as it is found</Empty>
      </Panel>
    );
  }
  return (
    <Panel title="what each stage found"
      right={<div className="flex items-center gap-1.5">
        {!!threats.length && <Badge color="var(--color-accent)">{threats.length} threats</Badge>}
        {!!totalEvidence && <Badge color="var(--color-good)">{totalEvidence} evidence</Badge>}
      </div>}>
      <div className="space-y-2">
        {!!threats.length && (
          <div>
            <div className="mb-1 text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">stride · threat model</div>
            <div className="flex flex-wrap gap-1">
              {threats.map((t, i) => (
                <span key={i} title={t.note || ""}
                  className="rounded border px-1.5 py-0.5 text-[10px]"
                  style={{ borderColor: `${wsc(t.status || "open")}55`, color: "var(--color-ink-dim)" }}>
                  <span className="mono text-[var(--color-ink-faint)]">{t.cat}</span> {t.threat.slice(0, 64)}
                </span>
              ))}
            </div>
          </div>
        )}
        {stages.map((s) => (
          <div key={s.id} className="rounded-md border-l-2 bg-[var(--color-panel-2)] py-1.5 pl-2.5 pr-2"
            style={{ borderLeftColor: wsc(s.status) }}>
            <div className="mb-1 flex flex-wrap items-baseline gap-2">
              <button onClick={() => onGoToStep("wstg", s.id)}
                className="mono text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-accent)]">{s.id}</button>
              <span className="text-[11px] text-[var(--color-ink)]">{s.name}</span>
              <Badge color={wsc(s.status)}>{s.status}</Badge>
              {s.at && <span className="text-[10px] text-[var(--color-ink-faint)]">{fmtAgo(s.at)}</span>}
            </div>
            <div className="space-y-0.5">
              {s.found.map((f, i) => (
                <div key={i} className="text-[11px] leading-snug">
                  <span className="text-[var(--color-ink-dim)]">{f.what}</span>
                  {f.evidence && <span className="mono ml-1.5 break-all text-[10px] text-[var(--color-accent)]">{f.evidence}</span>}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

// The picked-leads queue. Deliberately lives INSIDE the WSTG tab: it is the "what the walk turned
// up but we have not done yet" record, not a second worklist that competes with the checklist.
function FollowupQueue({ ws, onChanged, onTask, onGoToStep }:
  { ws: WorkspaceDetail; onChanged: () => void; onTask: (tid: number) => void;
    onGoToStep: (phase: "wstg", id: string) => void }) {
  const toast = useToast();
  const enc = encodeURIComponent(ws.key);
  const [showDone, setShowDone] = useState(false);
  const all = ws.followups || [];
  const open = all.filter((f) => f.status === "open");
  const rows = showDone ? all : open;
  if (!all.length) return null;

  const setStatus = async (id: string, status: string) => {
    try { await api.action(`/api/workspaces/${enc}/followup/status`, { id, status }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  const run = async (f: { id: string; origin: string; action: string | null; target: string | null }) => {
    if (!f.action || !f.origin.startsWith("WSTG")) return;
    try {
      const t = await api.action<any>(`/api/workspaces/${enc}/action`, { id: f.origin, action: f.action, target: f.target });
      const tid = t.task_id ?? t.id;
      if (tid != null) onTask(tid);
      toast("ok", `running: ${t.cmd || f.action}`);
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <Panel title="to-do list"
      right={
        <div className="flex items-center gap-2">
          <Badge color={open.length ? "var(--color-warn)" : "var(--color-good)"}>{open.length} open</Badge>
          <button onClick={() => setShowDone((s) => !s)}
            className="mono rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-ink-dim)]">
            {showDone ? "hide closed" : "show all"}
          </button>
        </div>
      }>
      <div className="mb-1.5 text-[10px] text-[var(--color-ink-faint)]">
        Everything you saved while working the steps, with the step that surfaced it. Nothing here has run.
      </div>
      <div className="space-y-1">
        {rows.map((f) => (
          <div key={f.id} className="flex flex-wrap items-start gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1.5">
            <Badge color={PRI_COLOR[f.priority]} filled={f.priority === "high"}>{f.priority}</Badge>
            <button onClick={() => f.origin.startsWith("WSTG") && onGoToStep("wstg", f.origin)}
              title="back to the step that surfaced this"
              className="mono shrink-0 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-accent)]">{f.origin}</button>
            <div className="min-w-[180px] flex-1">
              <div className={`text-[11px] ${f.status === "open" ? "text-[var(--color-ink)]" : "text-[var(--color-ink-faint)] line-through"}`}>{f.label}</div>
              {f.why && <div className="text-[10px] text-[var(--color-ink-faint)]">{f.why}</div>}
              {f.cmd && !f.action && (
                <div className="mono mt-0.5 break-all rounded bg-[var(--color-panel)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)]">{f.cmd}</div>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-1">
              {f.action && f.status === "open" && (
                <button onClick={() => run(f)}
                  className="mono rounded border border-[var(--color-border-bright)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">
                  ▸ run{f.target ? ` · ${f.target}` : ""}
                </button>
              )}
              {f.status === "open" ? (
                <>
                  <button onClick={() => setStatus(f.id, "done")}
                    className="mono rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:border-[var(--color-good)] hover:text-[var(--color-good)]">done</button>
                  <button onClick={() => setStatus(f.id, "dropped")}
                    className="mono rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-ink-dim)]">drop</button>
                </>
              ) : (
                <button onClick={() => setStatus(f.id, "open")}
                  className="mono rounded border border-[var(--color-border)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-ink-dim)]">reopen</button>
              )}
            </div>
          </div>
        ))}
        {!rows.length && <Empty>nothing outstanding — everything you saved is done or dropped</Empty>}
      </div>
    </Panel>
  );
}

// The persisted result of a step's last run. Read-back only — it never re-decides status; the
// operator's verdict lives on the item itself. Leads stay pickable so evidence found in a previous
// session is still actionable without re-running the step.
function PersistedCard({ ws, item, onTask, onChanged }:
  { ws: WorkspaceDetail; item: WstgItem; onTask: (tid: number) => void; onChanged: () => void }) {
  const toast = useToast();
  const enc = encodeURIComponent(ws.key);
  const card = item.card!;
  const [picked, setPicked] = useState<Record<number, boolean>>({});

  const pick = async (p: any, i: number) => {
    try {
      const r = await api.action<any>(`/api/workspaces/${enc}/followup`, { wid: item.id, item: p });
      setPicked((s) => ({ ...s, [i]: true }));
      toast("ok", r?.duplicate ? "already on the to-do list" : "added to the to-do list");
      onChanged();
    } catch (e: any) { toast("err", e.message); }
  };
  const run = async (p: any) => {
    if (!p.action) return;
    try {
      const t = await api.action<any>(`/api/workspaces/${enc}/action`, { id: item.id, action: p.action, target: p.target });
      const tid = t.task_id ?? t.id;
      if (tid != null) onTask(tid);
      toast("ok", `running: ${t.cmd || p.action}`);
    } catch (e: any) { toast("err", e.message); }
  };

  return (
    <div className="mt-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-2.5">
      <div className="mb-1.5 flex flex-wrap items-center gap-2">
        <span className="text-[10px] uppercase tracking-wider text-[var(--color-ink-faint)]">from the last run</span>
        {card.at && <span className="text-[10px] text-[var(--color-ink-faint)]">{fmtAgo(card.at)}</span>}
        <span className="text-[10px] text-[var(--color-ink-faint)]">— kept, so you do not have to re-run it</span>
      </div>
      {!!card.found?.length && (
        <div className="mb-2 space-y-1">
          {card.found.map((f, i) => (
            <div key={i} className="text-[11px]">
              <div className="text-[var(--color-ink)]">{f.what}</div>
              {f.evidence && <div className="mono break-all text-[10px] text-[var(--color-accent)]">{f.evidence}</div>}
            </div>
          ))}
        </div>
      )}
      {!!card.pursue?.length && (
        <div className="space-y-1">
          {card.pursue.map((p, i) => (
            <div key={i} className="flex flex-wrap items-start gap-2 border-l-2 pl-2"
              style={{ borderLeftColor: PRI_COLOR[p.priority] }}>
              <div className="min-w-[200px] flex-1 text-[11px] text-[var(--color-ink-dim)]">{p.label}</div>
              <div className="flex shrink-0 items-center gap-1">
                <button onClick={() => pick(p, i)} disabled={picked[i]}
                  className={`mono rounded border px-2 py-0.5 text-[10px] ${picked[i]
                    ? "border-[var(--color-good)]/50 text-[var(--color-good)]"
                    : "border-[var(--color-good)]/60 text-[var(--color-good)] hover:bg-[var(--color-good)]/10"}`}>
                  {picked[i] ? "✓ on to-do" : "＋ to-do"}
                </button>
                {p.action && (
                  <button onClick={() => run(p)}
                    className="mono rounded border border-[var(--color-border-bright)] px-2 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">▸ run</button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const REL_COLOR: Record<string, string> = {
  high: "var(--color-bad)", medium: "var(--color-warn)",
  low: "var(--color-ink-faint)", na: "var(--color-ink-faint)",
};

function WstgRow({ it, onPost, onGuide, actions = [], onRun }:
  { it: WstgItem; onPost: (b: { id: string; status: string; note?: string }) => void; onGuide: () => void;
    actions?: WstgAction[]; onRun?: (id: string, action: string, target: string | null) => void }) {
  const [note, setNote] = useState(it.note || "");
  useEffect(() => { setNote(it.note || ""); }, [it.note]);
  const saveNote = () => { if (note !== (it.note || "")) onPost({ id: it.id, status: it.status, note }); };
  // marking a status auto-stamps a note when none was typed, so nothing is worked without a trace
  const setStatus = (status: string) => {
    const n = note.trim() || (status !== "todo" ? (WSTG_DEFAULT_NOTE[status] || "") : "");
    if (n && n !== note) setNote(n);
    onPost({ id: it.id, status, note: n });
  };
  return (
   <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1.5">
    <div className="flex flex-wrap items-center gap-2">
      <span className="mono shrink-0 text-[10px] text-[var(--color-ink-faint)]" style={{ minWidth: 92 }}>{it.id}</span>
      {it.relevance && (
        <Badge color={REL_COLOR[it.relevance]} filled={it.relevance === "high"}>{it.relevance}</Badge>
      )}
      <button onClick={onGuide} title="work this test in the Guided walkthrough"
        className="mono shrink-0 rounded border border-[var(--color-border-bright)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">◎ guide</button>
      <span className="min-w-[160px] flex-1 text-[12px] text-[var(--color-ink)]">{it.name}</span>
      <input value={note} onChange={(e) => setNote(e.target.value)} onBlur={saveNote}
        onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()} placeholder="note…"
        className="mono w-48 rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
      <select value={it.status} onChange={(e) => setStatus(e.target.value)}
        className="mono shrink-0 rounded border px-2 py-1 text-[11px] outline-none"
        style={{ borderColor: `${wsc(it.status)}66`, color: wsc(it.status), background: `${wsc(it.status)}12` }}>
        {WSTG_STATUSES.map((s) => <option key={s} value={s} style={{ background: "var(--color-panel)", color: "var(--color-ink)" }}>{s}</option>)}
      </select>
    </div>
    {(it.rationale || actions.length > 0) && (
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 pl-[92px]">
        {it.rationale && (
          <span className="w-full text-[10px] italic text-[var(--color-ink-faint)]">{it.rationale}</span>
        )}
        {actions.map((a) => (
          <button key={`${a.id}:${a.target || ""}`} onClick={() => onRun?.(it.id, a.id, a.target)}
            title={`run: recon-ctl ${a.cmd}`}
            className="mono rounded border border-[var(--color-border-bright)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">
            ▸ {a.label}{a.target ? ` · ${a.target}` : ""}
          </button>
        ))}
      </div>
    )}
   </div>
  );
}

// --- STRIDE tab: 6-column threat board ---------------------------------------
function StrideTab({ ws, onChanged, onGoToStep }:
  { ws: WorkspaceDetail; onChanged: () => void; onGoToStep: (phase: "stride", cat: string) => void }) {
  const toast = useToast();
  const add = async (cat: string, threat: string) => {
    if (!threat.trim()) return;
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride`, { cat, threat: threat.trim() }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  const update = async (cat: string, t: StrideThreat, status: string) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride`, { cat, id: t.id, threat: t.threat, note: t.note, status }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  const del = async (cat: string, t: StrideThreat) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/stride/delete`, { cat, id: t.id }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  return (
    <div className="min-h-0 flex-1 overflow-auto pb-4">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {STRIDE_COLS.map((col) => (
          <StrideColumn key={col.cat} label={col.label} cat={col.cat}
            threats={ws.stride[col.cat] || []} onAdd={(v) => add(col.cat, v)}
            onCycle={(t) => update(col.cat, t, nextStride(t.status))} onDelete={(t) => del(col.cat, t)}
            onGuide={() => onGoToStep("stride", col.cat)} />
        ))}
      </div>
    </div>
  );
}
function nextStride(cur?: string) {
  const seq = ["todo", "in-progress", "finding", "na"];
  return seq[(seq.indexOf(cur || "todo") + 1) % seq.length];
}

function StrideColumn({ label, cat, threats, onAdd, onCycle, onDelete, onGuide }:
  { label: string; cat: string; threats: StrideThreat[]; onAdd: (v: string) => void;
    onCycle: (t: StrideThreat) => void; onDelete: (t: StrideThreat) => void; onGuide: () => void }) {
  const [val, setVal] = useState("");
  const submit = () => { onAdd(val); setVal(""); };
  return (
    <div className="flex flex-col rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)]">
      <div className="flex items-center justify-between border-b border-[var(--color-border)] px-3 py-2">
        <span className="text-xs font-semibold text-[var(--color-ink)]"><span className="mono text-[var(--color-accent)]">{cat}</span> · {label}</span>
        <div className="flex items-center gap-1.5">
          <button onClick={onGuide} title="work this category in the Guided walkthrough"
            className="mono rounded border border-[var(--color-border-bright)] px-1.5 py-0.5 text-[10px] text-[var(--color-ink-dim)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]">◎ guide</button>
          <Badge>{threats.length}</Badge>
        </div>
      </div>
      <div className="flex-1 space-y-1.5 p-2">
        {threats.map((t, i) => (
          <div key={t.id || i} className="group rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1.5">
            <div className="flex items-start gap-1.5">
              <button onClick={() => onCycle(t)} title={`${t.status || "todo"} — click to cycle`}
                className="mt-0.5 h-2 w-2 shrink-0 rounded-full" style={{ background: wsc(t.status) }} />
              <span className="min-w-0 flex-1 text-[11px] text-[var(--color-ink)]">{t.threat}</span>
              <button onClick={() => onDelete(t)} title="delete threat"
                className="shrink-0 rounded px-1 text-[11px] text-[var(--color-ink-faint)] opacity-0 transition hover:text-[var(--color-bad)] group-hover:opacity-100">✕</button>
            </div>
            {t.note && <div className="mt-1 pl-3.5 text-[10px] text-[var(--color-ink-faint)]">{t.note}</div>}
            {t.hosts && t.hosts.length > 0 && (
              <div className="mt-1 flex flex-wrap gap-1 pl-3.5">
                {t.hosts.map((h) => <span key={h} className="mono truncate rounded bg-[var(--color-panel)] px-1 py-0.5 text-[9px] text-[var(--color-ink-faint)]" style={{ maxWidth: 150 }}>{h}</span>)}
              </div>
            )}
          </div>
        ))}
        {!threats.length && <div className="px-1 py-2 text-[10px] text-[var(--color-ink-faint)]">no threats</div>}
      </div>
      <div className="border-t border-[var(--color-border)] p-2">
        <input value={val} onChange={(e) => setVal(e.target.value)} onKeyDown={(e) => e.key === "Enter" && submit()}
          placeholder="+ add threat…"
          className="mono w-full rounded border border-[var(--color-border-bright)] bg-[var(--color-panel-2)] px-2 py-1 text-[11px] outline-none focus:border-[var(--color-accent)]" />
      </div>
    </div>
  );
}

// --- Notes / Timeline tab ----------------------------------------------------
function NotesTab({ ws, onChanged }: { ws: WorkspaceDetail; onChanged: () => void }) {
  const toast = useToast();
  const [text, setText] = useState("");
  const add = async () => {
    if (!text.trim()) return;
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/note`, { text: text.trim() }); setText(""); toast("ok", "note saved"); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  const del = async (index: number) => {
    try { await api.action(`/api/workspaces/${encodeURIComponent(ws.key)}/note/delete`, { index }); onChanged(); }
    catch (e: any) { toast("err", e.message); }
  };
  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-auto pb-4 lg:grid-cols-2">
      <Panel title="notes">
        <div className="mb-3 flex items-start gap-2">
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={2} placeholder="add a program note…"
            onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) add(); }}
            className="mono flex-1 resize-none rounded-md border border-[var(--color-border-bright)] bg-[var(--color-panel-2)] px-2.5 py-1.5 text-[11px] outline-none focus:border-[var(--color-accent)]" />
          <Btn size="sm" variant="primary" onClick={add}>add</Btn>
        </div>
        {!ws.notes.length ? <Empty>no notes yet</Empty> : (
          <div className="space-y-1.5">
            {ws.notes.map((n, i) => (
              <div key={i} className="group flex items-start gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1.5">
                <div className="min-w-0 flex-1">
                  <div className="text-[10px] text-[var(--color-ink-faint)]">{fmtAgo(n.ts)}</div>
                  <div className="mt-0.5 text-[12px] text-[var(--color-ink)]">{n.text}</div>
                </div>
                <button onClick={() => del(i)} title="delete note"
                  className="shrink-0 rounded px-1 text-[11px] text-[var(--color-ink-faint)] opacity-0 transition hover:text-[var(--color-bad)] group-hover:opacity-100">✕</button>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="timeline · history">
        {!ws.history.length ? <Empty>no history yet</Empty> : (
          <ol className="relative space-y-3 border-l border-[var(--color-border)] pl-4">
            {ws.history.map((h, i) => (
              <li key={i} className="relative">
                <span className="absolute -left-[21px] top-1 h-2 w-2 rounded-full" style={{ background: "var(--color-accent)" }} />
                <div className="text-[12px] text-[var(--color-ink)]">{h.event}</div>
                <div className="text-[10px] text-[var(--color-ink-faint)]">{fmtAgo(h.ts)}</div>
              </li>
            ))}
          </ol>
        )}
      </Panel>
    </div>
  );
}

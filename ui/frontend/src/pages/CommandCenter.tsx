import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useFetch } from "../hooks";
import type { Overview } from "../api";
import { Panel, Stat, Badge, Dot, Empty, Spinner } from "../components/ui";
import { HostDrawer } from "../components/HostDrawer";
import type { WorklistData } from "./Leads";
import { fmtAgo, fmtDuration, fmtNum, stateColor, verdictColor, priorityColor, severityColor } from "../format";

const STATE_ORDER = ["confirmed", "reported", "submitted", "verifying", "scored", "discovered", "dismissed", "lead_exhausted"];

export default function CommandCenter() {
  const { data, loading, refetch } = useFetch<Overview>("/api/overview");
  const [host, setHost] = useState<string | null>(null);

  useEffect(() => {
    const t = setInterval(refetch, 10000);
    return () => clearInterval(t);
  }, [refetch]);

  if (!data && loading) return <Spinner />;
  if (!data) return <Empty>backend unreachable</Empty>;

  const fbs = data.findings_by_state || {};
  const totalFindings = Object.values(fbs).reduce((a, b) => a + b, 0);
  const actionable = (fbs.confirmed || 0) + (fbs.reported || 0);
  const d = data.daemon;

  return (
    <div className="fade-in space-y-5">
      <div className="flex items-baseline justify-between">
        <h1 className="text-lg font-semibold">Command Center</h1>
        <span className="text-xs text-[var(--color-ink-faint)]">auto-refresh · 10s</span>
      </div>

      {/* headline stats */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-6">
        <Stat label="Actionable" value={actionable} color="var(--color-good)"
          sub={`${fbs.confirmed || 0} confirmed · ${fbs.reported || 0} reported`} />
        <Stat label="Submitted" value={fbs.submitted || 0} color="var(--color-accent)" />
        <Stat label="Findings" value={fmtNum(totalFindings)} sub={`${fbs.dismissed || 0} dismissed`} />
        <Stat label="Daemon" value={d.alive ? "UP" : "DOWN"}
          color={d.alive ? "var(--color-good)" : "var(--color-bad)"}
          sub={d.alive ? `${fmtDuration(d.uptime_sec)} · ${d.lane_procs} lanes` : "stopped"} />
        <Stat label="Queue" value={fmtNum(data.queue?.inbox ?? 0)} sub={`${data.queue?.done ?? 0} done`} />
        <Stat label="ES docs" value={fmtNum(data.es?.docs)} color="var(--color-info)"
          sub={data.es?.reachable ? data.es.status : "offline"} />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {/* findings by state */}
        <Panel title="Findings by state" className="lg:col-span-1">
          <div className="space-y-2">
            {STATE_ORDER.filter((s) => fbs[s]).map((s) => {
              const n = fbs[s];
              const pct = totalFindings ? (n / totalFindings) * 100 : 0;
              return (
                <div key={s} className="flex items-center gap-3">
                  <div className="flex w-32 items-center gap-2">
                    <Dot color={stateColor[s] || "var(--color-ink-faint)"} />
                    <span className="text-xs text-[var(--color-ink-dim)]">{s}</span>
                  </div>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[var(--color-panel-2)]">
                    <div className="h-full rounded-full" style={{ width: `${pct}%`, background: stateColor[s] || "var(--color-ink-faint)" }} />
                  </div>
                  <span className="mono w-10 text-right text-xs text-[var(--color-ink)]">{n}</span>
                </div>
              );
            })}
          </div>
        </Panel>

        {/* system health */}
        <Panel title="System" className="lg:col-span-2">
          <div className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm md:grid-cols-3">
            <HealthRow label="VPN / egress" ok={data.vpn.up}
              value={data.vpn.up ? "Mullvad up" : "DOWN"} detail={data.vpn.reason || undefined} />
            <HealthRow label="Elasticsearch" ok={!!data.es.reachable}
              value={data.es.reachable ? `${data.es.status}` : "offline"}
              detail={data.es.reachable ? `${data.es.active_shards} shards` : data.es.error} />
            <HealthRow label="Daemon" ok={d.alive}
              value={d.alive ? `pid ${d.pid}` : "stopped"}
              detail={d.alive ? `${d.lane_procs} lane procs` : undefined} />
            <HealthRow label="Maintenance" ok={!d.maintenance} value={d.maintenance ? "ON" : "off"} invert />
            <HealthRow label="Keepalive" ok={!d.keepalive_tripped} value={d.keepalive_tripped ? "TRIPPED" : "ok"} invert />
            <HealthRow label="Killswitches" ok={data.killswitches.length === 0}
              value={data.killswitches.length ? `${data.killswitches.length} active` : "none"} invert
              detail={data.killswitches.map((k) => k.lane).join(", ") || undefined} />
          </div>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* recent confirmed */}
        <Panel title="Recent confirmed" right={<Badge color="var(--color-good)">{data.recent_confirmed.length}</Badge>}>
          {data.recent_confirmed.length === 0 ? (
            <Empty>nothing confirmed yet</Empty>
          ) : (
            <div className="space-y-1">
              {data.recent_confirmed.map((f) => (
                <div key={f.id} className="flex items-center gap-2 rounded-md px-2 py-1.5 hover:bg-[var(--color-panel-2)]">
                  <Badge color={stateColor[f.state]}>{f.state}</Badge>
                  <span className="mono truncate text-xs text-[var(--color-ink)]" title={f.host}>{f.host}</span>
                  {f.vuln_class && <span className="text-xs text-[var(--color-ink-faint)]">{f.vuln_class}</span>}
                  <div className="ml-auto flex items-center gap-2">
                    {f.ai_verdict && <Badge color={verdictColor[f.ai_verdict] || "var(--color-ink-dim)"}>{f.ai_verdict}</Badge>}
                    {f.priority && <Badge color={priorityColor[f.priority]}>{f.priority}</Badge>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        {/* the worklist: confirmed vulns only (same feed and gate as /leads) */}
        <WorklistWidget onHost={setHost} />
      </div>

      <NewCodeWidget onHost={setHost} />

      {host && <HostDrawer host={host} onClose={() => setHost(null)} />}
    </div>
  );
}

function WorklistWidget({ onHost }: { onHost: (h: string) => void }) {
  const { data } = useFetch<WorklistData>("/api/worklist");
  const items = data ? [...data.ready, ...data.check] : [];
  const shown = items.slice(0, 8);

  return (
    <Panel
      title="Worklist"
      right={<Link to="/leads" className="text-[10px] text-[var(--color-accent)] hover:underline">open →</Link>}
    >
      {!data ? <Spinner /> : !shown.length ? (
        <Empty hint={data.newest_mint ? `newest mint ${fmtAgo(data.newest_mint)}` : "nothing minted yet"}>
          nothing real to work on
        </Empty>
      ) : (
        <div className="max-h-80 space-y-1 overflow-auto">
          {shown.map((w) => (
            <div key={w.id} className="flex items-center gap-2 rounded-md px-2 py-1.5 hover:bg-[var(--color-panel-2)]">
              <Badge color={severityColor[w.severity]} filled>{w.severity.toUpperCase()}</Badge>
              <button onClick={() => onHost(w.host)}
                className="mono truncate text-xs text-[var(--color-ink)] hover:text-[var(--color-accent)]">{w.host}</button>
              <span className="min-w-0 flex-1 truncate text-[11px] text-[var(--color-ink-faint)]" title={w.impact}>{w.impact}</span>
              {w.verdict === "real" && <Badge color="var(--color-good)">ready</Badge>}
            </div>
          ))}
          {items.length > shown.length && (
            <Link to="/leads" className="block px-2 pt-1 text-[10px] text-[var(--color-ink-faint)] hover:text-[var(--color-accent)]">
              +{items.length - shown.length} more · open the worklist →
            </Link>
          )}
        </div>
      )}
    </Panel>
  );
}

// Routes that APPEARED in a watched host's JS since our first pass (tools/js_watch.py). New code is
// the least-tested surface on a target; these hosts go to the ai-hunter first.
interface JsWatch {
  daily: { day: string; new_routes: number; hosts: number; changed_files: number; checked: number }[];
  watched_hosts: number;
  recent: { host: string; route: string; program: string; source_url: string | null; new_since: number }[];
}

function NewCodeWidget({ onHost }: { onHost: (h: string) => void }) {
  const { data } = useFetch<JsWatch>("/api/jswatch?days=14");
  if (!data) return null;
  const max = Math.max(1, ...data.daily.map((d) => d.new_routes));
  const today = data.daily[0]?.day === new Date().toISOString().slice(0, 10) ? data.daily[0] : null;
  const byHost: Record<string, JsWatch["recent"]> = {};
  for (const r of data.recent) (byHost[r.host] ||= []).push(r);
  const hosts = Object.entries(byHost).slice(0, 12);
  return (
    <Panel title="New code (JS changes)"
      right={<span className="text-[10px] text-[var(--color-ink-faint)]">{data.watched_hosts} hosts watched · today {today?.new_routes ?? 0} new route(s)</span>}>
      {data.daily.length === 0 ? <Empty hint="first look at each host is a silent baseline">no changes seen yet</Empty> : (
        <div className="space-y-3">
          <div className="flex h-12 items-end gap-1">
            {[...data.daily].reverse().map((d) => (
              <div key={d.day} title={`${d.day}: ${d.new_routes} new route(s) on ${d.hosts} host(s), ${d.checked} checked`}
                className="flex-1 rounded-sm bg-[var(--color-accent)]"
                style={{ height: `${Math.max(4, (d.new_routes / max) * 100)}%`, opacity: d.new_routes ? 0.85 : 0.2 }} />
            ))}
          </div>
          <div className="max-h-80 space-y-2 overflow-auto">
            {hosts.map(([h, rs]) => (
              <div key={h} className="rounded-md px-2 py-1 hover:bg-[var(--color-panel-2)]">
                <div className="flex items-center gap-2">
                  <button onClick={() => onHost(h)} className="mono truncate text-xs text-[var(--color-ink)] hover:text-[var(--color-accent)]">{h}</button>
                  <span className="text-[11px] text-[var(--color-ink-faint)]">{rs[0].program}</span>
                  <span className="ml-auto text-[11px] text-[var(--color-ink-faint)]">{rs.length} new · {fmtAgo(rs[0].new_since)}</span>
                </div>
                <div className="mono mt-0.5 truncate text-[11px] text-[var(--color-ink-dim)]" title={rs.map((r) => r.route).join("\n")}>
                  {rs.slice(0, 4).map((r) => r.route).join("  ·  ")}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </Panel>
  );
}

function HealthRow({ label, ok, value, detail, invert }:
  { label: string; ok: boolean; value: string; detail?: string; invert?: boolean }) {
  const color = ok ? "var(--color-good)" : invert ? "var(--color-warn)" : "var(--color-bad)";
  return (
    <div>
      <div className="text-[11px] uppercase tracking-wider text-[var(--color-ink-faint)]">{label}</div>
      <div className="mt-1 flex items-center gap-2">
        <Dot color={color} pulse={!ok && !invert} />
        <span className="mono text-sm" style={{ color }}>{value}</span>
      </div>
      {detail && <div className="mt-0.5 truncate text-[11px] text-[var(--color-ink-faint)]" title={detail}>{detail}</div>}
    </div>
  );
}

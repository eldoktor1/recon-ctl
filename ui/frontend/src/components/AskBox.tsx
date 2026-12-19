import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Btn, useToast } from "./controls";

// One "Needs you" item: something an engine worker could not do alone (a login, an account, a
// CAPTCHA, a judgement). Answering it becomes an operator fact the planner reads, and the task
// that stopped to wait runs again. Dismiss closes it without resuming. Server: store.answer_ask.

export interface Ask { id: number; text: string; status?: string; answer?: string | null; target?: string; task_id?: string }

export function AskBox({ ask, onDone, showTask }: { ask: Ask; onDone: () => void; showTask?: boolean }) {
  const toast = useToast();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  if (ask.status && ask.status !== "open") {
    return (
      <div className="px-3 py-2 text-sm">
        <div className="text-[var(--color-ink-dim)]">{ask.text}</div>
        <div className="mt-1 text-xs text-[var(--color-ink-faint)]">
          {ask.status === "answered" ? <>answered: {ask.answer}</> : "dismissed"}
        </div>
      </div>
    );
  }
  const send = async (dismiss: boolean) => {
    setBusy(true);
    try {
      const r = await api.action<{ resumed: boolean }>(
        `/api/engine/asks/${ask.id}/${dismiss ? "dismiss" : "answer"}`, dismiss ? {} : { answer: text });
      toast("ok", dismiss ? "dismissed" : r.resumed ? "answered: the task runs again" : "answered");
      setText("");
      onDone();
    } catch (e: any) { toast("err", e.message); }
    setBusy(false);
  };
  return (
    <div className="space-y-1.5 px-3 py-2 text-sm">
      {showTask && ask.target && (
        <div className="text-[11px] text-[var(--color-ink-faint)]">
          <Link className="mono hover:text-[var(--color-accent)]" to={`/engine?task=${ask.task_id}`}>{ask.target}</Link>
        </div>
      )}
      <div>{ask.text}</div>
      <div className="flex items-start gap-2">
        <textarea rows={2} value={text} onChange={(e) => setText(e.target.value)}
          placeholder="your answer: what you did, or what the engine should do instead"
          className="flex-1 rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2 py-1 text-xs" />
        <div className="flex flex-col gap-1">
          <Btn size="sm" variant="primary" onClick={() => send(false)} disabled={busy || !text.trim()}>Answer</Btn>
          <Btn size="sm" onClick={() => send(true)} disabled={busy}>Dismiss</Btn>
        </div>
      </div>
    </div>
  );
}

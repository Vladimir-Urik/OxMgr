import { useEffect, useRef, useState, type PointerEvent } from "react";
import { stripAnsi } from "../ansi";
import { clockTime, commandLine, readStored, relativeTime, writeStored, formatBytes, formatPercent, statusLabel, uptime } from "../format";
import type { Action, BusEvent, ManagedProcess } from "../types";
import type { LiveState } from "../useLive";
import { useModal } from "../useModal";
import { ChevronDownIcon, ChevronUpIcon, CloseIcon, MaximizeIcon, MinimizeIcon } from "./Icons";
import { ProcessHistory } from "./ProcessHistory";
import { ProcessLogs } from "./ProcessLogs";

export type DrawerTab = "logs" | "history" | "details";
const TABS: { id: DrawerTab; label: string }[] = [
  { id: "logs", label: "Logs" },
  { id: "history", label: "History" },
  { id: "details", label: "Details" },
];

const WIDTH_KEY = "oxmgr.drawer.width";
const DEFAULT_WIDTH = 880;
const MIN_WIDTH = 420;

function clampDrawerWidth(width: number): number {
  const max = Math.max(MIN_WIDTH, window.innerWidth - 40);
  return Math.max(MIN_WIDTH, Math.min(width, max));
}

interface Props {
  process: ManagedProcess;
  tab: DrawerTab;
  nowSecs: number;
  busy: boolean;
  followLogs: LiveState["followLogs"];
  liveEvents: BusEvent[];
  onTab: (tab: DrawerTab) => void;
  onAction: (process: ManagedProcess, action: Action) => void;
  onClose: () => void;
}

export function ProcessDrawer({ process, tab, nowSecs, busy, followLogs, liveEvents, onTab, onAction, onClose }: Props) {
  const running = process.status === "running" || process.status === "restarting";
  const job = Boolean(process.schedule);
  const paused = job && process.desired_state === "stopped";
  const drawer = useRef<HTMLElement>(null);
  const dragging = useRef(false);
  const [width, setWidth] = useState(() =>
    clampDrawerWidth(Number(readStored(WIDTH_KEY)) || DEFAULT_WIDTH),
  );
  const [fullscreen, setFullscreen] = useState(false);
  const [statsVisible, setStatsVisible] = useState(true);
  useModal(drawer, onClose, { initialFocus: drawer });

  useEffect(() => () => {
    document.body.style.userSelect = "";
    document.body.style.cursor = "";
  }, []);

  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      setFullscreen(false);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [fullscreen]);

  const applyWidth = (next: number, persist = false) => {
    const value = clampDrawerWidth(next);
    setWidth(value);
    if (persist) writeStored(WIDTH_KEY, String(value));
  };
  const startResize = (event: PointerEvent<HTMLDivElement>) => {
    event.preventDefault();
    dragging.current = true;
    event.currentTarget.setPointerCapture(event.pointerId);
    document.body.style.userSelect = "none";
    document.body.style.cursor = "col-resize";
  };
  const moveResize = (event: PointerEvent<HTMLDivElement>) => {
    if (dragging.current) applyWidth(window.innerWidth - event.clientX);
  };
  const stopResize = (event: PointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    dragging.current = false;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    document.body.style.userSelect = "";
    document.body.style.cursor = "";
    applyWidth(window.innerWidth - event.clientX, true);
  };

  return (
    <div className="overlay" onClick={onClose}>
      <aside
        ref={drawer}
        className={`drawer${fullscreen ? " fullscreen" : ""}`}
        style={{ width: fullscreen ? "100vw" : width }}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={`Process ${process.name}`}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="drawer-head">
          <div className="drawer-title">
            <h2>{process.name}</h2>
            <span className={`pill ${process.status}`}>
              <span className="dot" />
              {statusLabel(process.status)}
            </span>
          </div>
          <div className="segmented drawer-tabs" role="tablist" aria-label="Process sections">
            {TABS.map(({ id, label }) => (
              <button
                key={id}
                type="button"
                role="tab"
                id={`tab-${id}`}
                aria-selected={tab === id}
                aria-controls="process-panel"
                onClick={() => onTab(id)}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="drawer-actions">
            {job ? (
              <>
                <button type="button" className="btn btn-sm" disabled={busy || running} onClick={() => onAction(process, "restart")}>
                  {paused ? "Resume and run" : "Run now"}
                </button>
                <button type="button" className="btn btn-sm btn-danger" disabled={busy || paused} onClick={() => onAction(process, "stop")}>
                  {running ? "Stop run" : "Pause"}
                </button>
              </>
            ) : (
              <>
                <button type="button" className="btn btn-sm" disabled={busy || !running} onClick={() => onAction(process, "reload")}>
                  Reload
                </button>
                <button type="button" className="btn btn-sm" disabled={busy} onClick={() => onAction(process, "restart")}>
                  {running ? "Restart" : "Start"}
                </button>
                <button type="button" className="btn btn-sm btn-danger" disabled={busy || !running} onClick={() => onAction(process, "stop")}>
                  Stop
                </button>
              </>
            )}
            <button
              type="button"
              className="icon-btn"
              aria-label={fullscreen ? "Exit fullscreen" : "Fullscreen"}
              title={fullscreen ? "Exit fullscreen · Esc" : "Fullscreen · Esc to exit"}
              onClick={() => setFullscreen((value) => !value)}
            >
              {fullscreen ? <MinimizeIcon /> : <MaximizeIcon />}
            </button>
            <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
              <CloseIcon />
            </button>
          </div>
        </div>
        {!fullscreen && (
          <div
            className="drawer-resizer"
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize process panel"
            tabIndex={0}
            onPointerDown={startResize}
            onPointerMove={moveResize}
            onPointerUp={stopResize}
            onPointerCancel={stopResize}
            onKeyDown={(event) => {
              if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
              event.preventDefault();
              applyWidth(width + (event.key === "ArrowLeft" ? 24 : -24), true);
            }}
          />
        )}

        <button
          type="button"
          className="stats-toggle"
          aria-label={statsVisible ? "Hide stats" : "Show stats"}
          title={statsVisible ? "Hide stats" : "Show stats"}
          onClick={() => setStatsVisible((value) => !value)}
        >
          {statsVisible ? <ChevronUpIcon /> : <ChevronDownIcon />}
        </button>

        <div className="drawer-body">
          {statsVisible && (
            <div className="stats">
              <Stat label="CPU" value={formatPercent(process.cpu_percent)} />
              <Stat label="Memory" value={formatBytes(process.memory_bytes)} />
              {job ? (
                <Stat
                  label="Next run"
                  value={paused ? "paused" : process.next_run_at ? relativeTime(process.next_run_at, nowSecs) : "-"}
                />
              ) : (
                <Stat label="Uptime" value={uptime(process, nowSecs)} />
              )}
              <Stat label="PID" value={String(process.pid ?? "-")} />
              <Stat label="Restarts" value={`${process.restart_count} / ${process.max_restarts}`} />
            </div>
          )}

          <div id="process-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="tab-panel">
            {tab === "logs" ? (
              <ProcessLogs process={process} followLogs={followLogs} />
            ) : tab === "history" ? (
              <ProcessHistory process={process} nowSecs={nowSecs} liveEvents={liveEvents} />
            ) : (
              <Details process={process} />
            )}
          </div>
        </div>
      </aside>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
    </div>
  );
}

function Details({ process }: { process: ManagedProcess }) {
  const rows: [string, string][] = [
    ["ID", String(process.id)],
    ["Namespace", process.namespace ?? "-"],
    ["Command", commandLine(process)],
    ["Working dir", process.cwd ?? "-"],
    ["Desired state", process.desired_state],
    ["Health", process.health_status + (process.last_health_error ? ` · ${process.last_health_error}` : "")],
    ["Last exit code", process.last_exit_code === null ? "-" : String(process.last_exit_code)],
    ["Started", process.last_started_at ? clockTime(process.last_started_at) : "-"],
    ["Stopped", process.last_stopped_at ? clockTime(process.last_stopped_at) : "-"],
    ["Mode", process.cluster_mode ? `cluster × ${process.cluster_instances ?? "auto"}` : "single"],
    ["Watch", process.watch ? "on" : "off"],
    ["Cron restart", process.cron_restart ?? "-"],
    ...(process.schedule ? ([["Schedule", process.schedule]] as [string, string][]) : []),
    ["stdout log", process.stdout_log],
    ["stderr log", process.stderr_log],
  ];
  return (
    <>
      {process.last_error && (
        <div className="error-box">
          <code>{stripAnsi(process.last_error)}</code>
        </div>
      )}
      <dl className="kv">
        {rows.map(([key, value]) => (
          <div key={key} style={{ display: "contents" }}>
            <dt>{key}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </>
  );
}

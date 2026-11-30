import { useEffect, useRef, useState } from "react";
import { describeEvent, eventKey } from "../events";
import { readStored, relativeTime, writeStored } from "../format";
import type { BusEvent } from "../types";
import { BellIcon } from "./Icons";

const SEEN_KEY = "oxmgr.alerts.seen";
const DESKTOP_KEY = "oxmgr.alerts.desktop";

interface Props {
  /** All known events, newest first (saved history plus live). */
  events: BusEvent[];
  /** Events that arrived live, newest first; only these raise desktop notifications. */
  liveEvents: BusEvent[];
  nowSecs: number;
  onOpen: (processName: string) => void;
}

const desktopSupported = typeof window !== "undefined" && "Notification" in window;

export function Alerts({ events, liveEvents, nowSecs, onOpen }: Props) {
  const [open, setOpen] = useState(false);
  const [seen, setSeen] = useState(() => Number(readStored(SEEN_KEY)) || 0);
  const [desktop, setDesktop] = useState(
    () => desktopSupported && readStored(DESKTOP_KEY) === "true" && Notification.permission === "granted",
  );
  const root = useRef<HTMLDivElement>(null);
  const notified = useRef(new Set<string>());

  const alerts = events.filter((event) => describeEvent(event).alert).slice(0, 30);
  const unread = alerts.filter((event) => event.at > seen).length;

  // Close on outside click and Escape.
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  // Desktop notification for each new live alert.
  useEffect(() => {
    for (const event of liveEvents) {
      const key = eventKey(event);
      if (notified.current.has(key)) continue;
      notified.current.add(key);
      const view = describeEvent(event);
      if (!desktop || !view.alert) continue;
      try {
        const notification = new Notification(`${event.process?.name ?? "oxmgr"} ${view.label}`, {
          body: view.detail || undefined,
          tag: key,
        });
        notification.onclick = () => {
          window.focus();
          if (event.process?.name) onOpen(event.process.name);
        };
      } catch {
        // Some browsers only allow notifications from a service worker.
      }
    }
  }, [liveEvents, desktop, onOpen]);

  const markRead = () => {
    const latest = alerts[0]?.at ?? Math.floor(Date.now() / 1000);
    setSeen(latest);
    writeStored(SEEN_KEY, String(latest));
  };

  const toggleDesktop = async () => {
    if (!desktopSupported) return;
    if (desktop) {
      setDesktop(false);
      writeStored(DESKTOP_KEY, "false");
      return;
    }
    const permission =
      Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
    const enabled = permission === "granted";
    setDesktop(enabled);
    writeStored(DESKTOP_KEY, String(enabled));
  };

  return (
    <div className="alerts" ref={root}>
      <button
        type="button"
        className={`icon-btn bell${unread ? " has-unread" : ""}`}
        aria-label={unread ? `Alerts, ${unread} unread` : "Alerts"}
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((value) => !value)}
      >
        <BellIcon />
        {unread > 0 && <span className="bell-count">{unread > 9 ? "9+" : unread}</span>}
      </button>

      {open && (
        <div className="alerts-panel" role="dialog" aria-label="Alerts">
          <div className="alerts-head">
            <h2>Alerts</h2>
            <button type="button" className="link-btn" disabled={unread === 0} onClick={markRead}>
              Mark all read
            </button>
          </div>

          {alerts.length === 0 ? (
            <p className="alerts-empty">
              No crashes or failed jobs. Problems with your processes show up here.
            </p>
          ) : (
            <ul className="alerts-list">
              {alerts.map((event) => {
                const view = describeEvent(event);
                const name = event.process?.name ?? "daemon";
                return (
                  <li key={eventKey(event)}>
                    <button
                      type="button"
                      className={`alert-item ${view.tone}${event.at > seen ? " unread" : ""}`}
                      onClick={() => {
                        setOpen(false);
                        if (event.process?.name) onOpen(event.process.name);
                      }}
                    >
                      <span className="alert-dot" aria-hidden="true" />
                      <span className="alert-text">
                        <strong>
                          {name} <span>{view.label}</span>
                        </strong>
                        {view.detail && <small>{view.detail}</small>}
                      </span>
                      <time dateTime={new Date(event.at * 1000).toISOString()}>{relativeTime(event.at, nowSecs)}</time>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          <div className="alerts-foot">
            {desktopSupported ? (
              <label className="check">
                <input type="checkbox" checked={desktop} onChange={() => void toggleDesktop()} />
                Desktop notifications for new alerts
              </label>
            ) : (
              <span className="muted">This browser cannot show desktop notifications.</span>
            )}
            <span className="muted">
              Slack, Discord and phone alerts: <code className="mono">oxmgr notify</code>
            </span>
          </div>
        </div>
      )}
    </div>
  );
}

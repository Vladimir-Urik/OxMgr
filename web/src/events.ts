import type { BusEvent } from "./types";
import { formatDuration } from "./format";

export type Tone = "ok" | "bad" | "warn" | "info" | "plain";

export interface EventView {
  /** Short label, e.g. "crashed", "job failed". */
  label: string;
  tone: Tone;
  /** One line of facts, e.g. "exit 1 after 3h 12m". */
  detail: string;
  /** Worth an alert in the bell and as a browser notification. */
  alert: boolean;
}

function exitText(code: number | null | undefined, signal: string | null | undefined): string {
  if (signal) return `killed by ${signal}`;
  if (code !== undefined && code !== null) return `exit ${code}`;
  return "";
}

function join(...parts: (string | false | undefined | null)[]): string {
  return parts.filter(Boolean).join(", ");
}

export function describeEvent(event: BusEvent): EventView {
  const data = event.data ?? {};
  switch (event.event) {
    case "process:started":
      return { label: "starting", tone: "info", detail: "", alert: false };
    case "process:online":
      return { label: "started", tone: "ok", detail: data.status === "running" ? "" : data.status ?? "", alert: false };
    case "process:stopped":
      return { label: "stopped", tone: "plain", detail: "stopped on request", alert: false };
    case "process:exited":
      return {
        label: "exited",
        tone: "plain",
        detail: join(exitText(data.exit_code, data.signal), data.uptime_secs !== undefined && `ran ${formatDuration(data.uptime_secs)}`),
        alert: false,
      };
    case "process:crashed":
      return {
        label: "crashed",
        tone: "bad",
        detail: join(exitText(data.exit_code, data.signal), data.uptime_secs !== undefined && `after ${formatDuration(data.uptime_secs)}`),
        alert: true,
      };
    case "process:restarting":
      return {
        label: "restarting",
        tone: "warn",
        detail: join(exitText(data.exit_code, data.signal), `attempt ${data.restart_count ?? "?"}`, data.delay_secs ? `in ${data.delay_secs}s` : "now"),
        alert: false,
      };
    case "process:errored":
      return { label: "gave up restarting", tone: "bad", detail: "manual restart required", alert: true };
    case "health:healthy":
      return { label: "healthy", tone: "ok", detail: "health check passed", alert: false };
    case "health:unhealthy":
      return {
        label: "unhealthy",
        tone: "warn",
        detail: join(data.failures !== undefined && `${data.failures} failed checks`, data.error),
        alert: true,
      };
    case "job:finished":
      return {
        label: data.success ? "job succeeded" : "job failed",
        tone: data.success ? "ok" : "bad",
        detail: join(
          exitText(data.exit_code, data.signal),
          data.duration_secs !== undefined && `took ${formatDuration(data.duration_secs)}`,
          data.trigger === "manual" && "run manually",
        ),
        alert: !data.success,
      };
    case "daemon:shutdown":
      return { label: "daemon shutdown", tone: "bad", detail: "", alert: false };
    default:
      return { label: event.event, tone: "plain", detail: "", alert: false };
  }
}

/** Stable identity for de-duplicating events from history and the live socket. */
export function eventKey(event: BusEvent): string {
  return `${event.at}:${event.event}:${event.process?.name ?? ""}:${event.data?.exit_code ?? ""}`;
}

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "./model.js";

/** Finding ids (6-character hash prefixes, never values) already reported by watch mode. */
export function loadSeen(stateDir: string): Set<string> {
  const p = join(stateDir, "watch-seen.json");
  if (!existsSync(p)) return new Set();
  try {
    return new Set(JSON.parse(readFileSync(p, "utf8")) as string[]);
  } catch {
    return new Set();
  }
}

export function saveSeen(stateDir: string, seen: Set<string>): void {
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, "watch-seen.json"), `${JSON.stringify([...seen].sort())}\n`);
}

/** New findings since the last check. Updates `seen`. */
export function newSince(findings: Finding[], seen: Set<string>): Finding[] {
  const fresh = findings.filter((f) => !seen.has(f.id));
  for (const f of fresh) seen.add(f.id);
  return fresh;
}

/** "30m", "2h", "45s", or plain minutes. */
export function parseInterval(s: string): number | undefined {
  const m = /^(\d+(?:\.\d+)?)\s*(s|m|h)?$/i.exec(s.trim());
  if (!m) return undefined;
  const n = Number(m[1]);
  const unit = (m[2] ?? "m").toLowerCase();
  const ms = n * (unit === "s" ? 1000 : unit === "h" ? 3_600_000 : 60_000);
  return ms >= 10_000 ? ms : undefined;
}

/** A desktop notification with counts only. Falls back silently where no notifier exists. */
export function notify(title: string, body: string, platform: NodeJS.Platform = process.platform): boolean {
  try {
    if (platform === "darwin") {
      execFileSync("osascript", ["-e", `display notification ${JSON.stringify(body)} with title ${JSON.stringify(title)}`], { stdio: "ignore" });
      return true;
    }
    if (platform === "linux") {
      execFileSync("notify-send", [title, body], { stdio: "ignore" });
      return true;
    }
    if (platform === "win32") {
      const script = `[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms');$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;$n.ShowBalloonTip(10000,${psQuote(title)},${psQuote(body)},'Warning');Start-Sleep -Seconds 5;$n.Dispose()`;
      execFileSync("powershell", ["-NoProfile", "-Command", script], { stdio: "ignore" });
      return true;
    }
  } catch {
    // No notifier available: the terminal output still says it.
  }
  return false;
}

const psQuote = (s: string) => `'${s.replace(/'/g, "''")}'`;

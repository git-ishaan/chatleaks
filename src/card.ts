import { AGENT_NAMES, type Agent, type Finding } from "./model.js";
import { box, renderCardTree, type RenderedCard } from "./render.js";

export interface CardCounts {
  secrets: number;
  live: number | undefined;
  agents: number;
  places: number;
  byAgent: { agent: Agent; secrets: number }[];
}

/** Only numbers and agent names: no values, paths, project names or types that could identify anything. */
export function countsOf(findings: Finding[], verified: boolean): CardCounts {
  const agents = new Map<Agent, number>();
  for (const f of findings) for (const a of f.agents) agents.set(a, (agents.get(a) ?? 0) + 1);
  // Shell history, MCP configs and other files are sources, not AI agents; the headline counts agents only.
  const aiAgents = [...agents.keys()].filter((a) => a !== "shell" && a !== "mcp-config" && a !== "file");
  return {
    secrets: findings.length,
    live: verified ? findings.filter((f) => f.status === "live" || f.status === "live-restricted").length : undefined,
    agents: aiAgents.length,
    places: findings.reduce((n, f) => n + f.places.length, 0),
    byAgent: [...agents].map(([agent, secrets]) => ({ agent, secrets })).sort((a, b) => b.secrets - a.secrets),
  };
}

export function cardSentence(c: CardCounts): string {
  const parts = [`${c.secrets} secret${c.secrets === 1 ? "" : "s"}`];
  if (c.live !== undefined) parts.push(`${c.live} still live`);
  parts.push(`${c.agents} agent${c.agents === 1 ? "" : "s"}`);
  return parts.join(" · ");
}

const C = { bg: "#0b0b0e", fg: "#fafafa", muted: "#a1a1aa", border: "rgba(255,255,255,0.10)", track: "rgba(255,255,255,0.06)", accent: "#fbbf24", live: "#fb7185" };

/** 1200×630 share card. */
export async function renderCard(c: CardCounts, opts: { mark?: boolean } = {}): Promise<RenderedCard> {
  const W = 1200;
  const H = 630;
  const pad = 64;
  const max = Math.max(1, ...c.byAgent.map((a) => a.secrets));
  const stat = (value: string, label: string, color: string) =>
    box({ flexDirection: "column", gap: 6 }, box({ fontSize: 96, fontWeight: 700, letterSpacing: -4, lineHeight: 1, color }, value), box({ fontSize: 22, color: C.muted }, label));

  const rows = c.byAgent.slice(0, 4).map((a) =>
    box(
      { alignItems: "center", gap: 16, fontFamily: "Mono", fontSize: 19, color: C.fg },
      box({ width: 190 }, AGENT_NAMES[a.agent]),
      box({ flexGrow: 1, height: 14, borderRadius: 999, backgroundColor: C.track }, box({ width: `${Math.max(3, (a.secrets / max) * 100)}%`, height: "100%", borderRadius: 999, backgroundColor: C.accent })),
      box({ width: 60, justifyContent: "flex-end", color: C.muted }, String(a.secrets)),
    ),
  );

  const tree = box(
    {
      width: W - 2 * pad,
      height: H - 2 * pad,
      boxSizing: "content-box",
      padding: pad,
      flexDirection: "column",
      justifyContent: "space-between",
      fontFamily: "Inter",
      color: C.fg,
      backgroundColor: C.bg,
      backgroundImage: "radial-gradient(circle at 0% 0%, rgba(251,191,36,0.14) 0%, transparent 45%), radial-gradient(circle at 100% 100%, rgba(251,113,133,0.08) 0%, transparent 40%)",
    },
    box(
      { flexDirection: "column", gap: 34 },
      box(
        { alignItems: "center", gap: 14, fontFamily: "Mono", fontSize: 16, letterSpacing: 2, color: C.muted },
        box({ width: 9, height: 9, borderRadius: 9, backgroundColor: C.accent }),
        "AI CHAT HISTORY CHECK",
      ),
      box(
        { gap: 64, alignItems: "flex-end" },
        stat(String(c.secrets), c.secrets === 1 ? "secret found" : "secrets found", C.fg),
        ...(c.live !== undefined ? [stat(String(c.live), "still live", c.live > 0 ? C.live : C.fg)] : []),
        stat(String(c.agents), c.agents === 1 ? "agent" : "agents", C.fg),
      ),
      box({ flexDirection: "column", gap: 12 }, ...rows),
    ),
    box(
      { borderTop: `1px solid ${C.border}`, paddingTop: 18, justifyContent: "space-between", fontFamily: "Mono", fontSize: 16, color: C.muted },
      box({}, c.live === undefined ? "scanned locally · nothing left this machine · live status not checked" : "scanned locally · checked with read-only provider calls"),
      ...(opts.mark === false ? [] : [box({ alignItems: "center", gap: 8, color: C.fg }, box({ width: 8, height: 8, borderRadius: 2, backgroundColor: C.accent }), "chatleaks")]),
    ),
  );
  const sentence = cardSentence(c);
  return renderCardTree(tree, { width: W, height: H, title: sentence, description: `${sentence}. ${c.byAgent.map((a) => `${AGENT_NAMES[a.agent]}: ${a.secrets}`).join(", ")}.`, idPrefix: "chatleaks" });
}

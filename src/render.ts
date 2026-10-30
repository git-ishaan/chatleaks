import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { Resvg } from "@resvg/resvg-js";
import satori, { type Font } from "satori";

/**
 * Shared share-card engine: a layout tree in, an accessible SVG and a PNG out.
 * Text is converted to paths, so the SVG renders the same everywhere without fonts installed.
 */

export interface CardNode {
  type: string;
  props: { style?: Record<string, string | number>; children?: CardChild | CardChild[] };
}
export type CardChild = CardNode | string;

/** A flex container. Satori requires `display: flex` on every element with more than one child. */
export const box = (style: Record<string, string | number>, ...children: CardChild[]): CardNode => ({
  type: "div",
  props: { style: { display: "flex", ...style }, children },
});

export interface RenderOptions {
  width: number;
  /** Omit to size the height to the content. */
  height?: number;
  /** Accessible name and description embedded in the SVG. */
  title: string;
  description: string;
  /** PNG pixel density. 2 gives sharp images on high-density screens. */
  scale?: number;
  /** Prefix for the title/desc element ids (default "card"), unique per card when inlining several in one page. */
  idPrefix?: string;
}

export interface RenderedCard {
  svg: string;
  png: Buffer;
  width: number;
  height: number;
}

const require = createRequire(import.meta.url);
let fonts: Font[] | undefined;

function loadFonts(): Font[] {
  const file = (pkg: string, name: string) => readFileSync(require.resolve(`${pkg}/files/${name}`));
  fonts ??= [
    { name: "Inter", data: file("@fontsource/inter", "inter-latin-400-normal.woff"), weight: 400, style: "normal" },
    { name: "Inter", data: file("@fontsource/inter", "inter-latin-600-normal.woff"), weight: 600, style: "normal" },
    { name: "Inter", data: file("@fontsource/inter", "inter-latin-700-normal.woff"), weight: 700, style: "normal" },
    { name: "Mono", data: file("@fontsource/jetbrains-mono", "jetbrains-mono-latin-400-normal.woff"), weight: 400, style: "normal" },
    { name: "Mono", data: file("@fontsource/jetbrains-mono", "jetbrains-mono-latin-500-normal.woff"), weight: 500, style: "normal" },
  ];
  return fonts;
}

export async function renderCardTree(tree: CardNode, opts: RenderOptions): Promise<RenderedCard> {
  const size = opts.height === undefined ? { width: opts.width } : { width: opts.width, height: opts.height };
  // Satori's element type comes from React; our plain object tree has the same shape.
  const raw = await satori(tree as Parameters<typeof satori>[0], { ...size, fonts: loadFonts() });
  const height = opts.height ?? Number(/<svg[^>]*\sheight="([\d.]+)"/.exec(raw)?.[1] ?? 0);
  const id = opts.idPrefix ?? "card";
  const svg = raw.replace(
    /^<svg([^>]*)>/,
    `<svg$1 role="img" aria-labelledby="${id}-title ${id}-desc"><title id="${id}-title">${xml(opts.title)}</title><desc id="${id}-desc">${xml(opts.description)}</desc>`,
  );
  const png = new Resvg(svg, { fitTo: { mode: "zoom", value: opts.scale ?? 1 }, font: { loadSystemFonts: false } }).render().asPng();
  return { svg, png, width: opts.width, height };
}

const xml = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

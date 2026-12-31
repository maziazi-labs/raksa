// The verdict cloth: one picture, five states. Pure geometry, no DOM.
// Render each layer as <path d={layer.d} className={layer.fill}>.

export type ClothState = "whole" | "torn" | "patched" | "partial" | "unwoven";
export interface ClothLayer {
  name: string;
  /** Token name from raksa-tokens.css, used as `fill-<token>`. */
  fill: string;
  d: string;
}
type Cell = readonly [column: number, row: number];

const TEAR: Record<number, readonly (readonly [number, number])[]> = {
  2: [[-2, 1], [-1, 2]],
  3: [[-1, 1], [-2, 2], [-1, 1]],
  4: [[-1, 1], [-2, 2], [-2, 3], [0, 2]],
  5: [[-1, 1], [-2, 2], [-2, 3], [-1, 3], [0, 1]],
};

const key = ([c, r]: Cell) => `${c},${r}`;
const squares = (cells: readonly Cell[], s: number) =>
  cells.map(([c, r]) => `M${c * s} ${r * s}h${s}v${s}h-${s}z`).join(" ");

/** `cols` and `rows` are cells, `s` is the cell size in px. `rows` must be 4 or more. */
export function clothLayers(
  state: ClothState,
  cols: number,
  rows: number,
  s: number,
): ClothLayer[] {
  const cx = Math.floor(cols / 2);
  const height = Math.max(2, Math.min(rows - 2, 5));
  const top = Math.floor((rows - height) / 2);
  const hole = new Set<string>();
  if (state === "torn" || state === "partial") {
    (TEAR[height] ?? []).forEach(([from, to], i) => {
      for (let c = cx + from; c < cx + to; c += 1) hole.add(key([c, top + i]));
    });
  }
  const base: Cell[] = [];
  for (let c = 0; c < cols; c += 1) {
    for (let r = 0; r < rows; r += 1) {
      if (hole.has(key([c, r])) || (state === "unwoven" && r < rows - 1)) continue;
      base.push([c, r]);
    }
  }
  const layers: ClothLayer[] = [];
  const add = (name: string, fill: string, d: string) => {
    if (d !== "") layers.push({ name, fill, d });
  };
  if (state === "unwoven") {
    const threads = Array.from(
      { length: cols },
      (_, c) => `M${c * s + s / 2 - 1} 0h2v${(rows - 1) * s}h-2z`,
    );
    add("threads", "line-strong", threads.join(" "));
  }
  const [light, cross, dark] =
    state === "whole" ? ["ink", "intact", "intact-field"] : ["ink", "line-strong", "term"];
  add("light", light, squares(base.filter(([c, r]) => c % 2 === 0 && r % 2 === 0), s));
  add("cross", cross, squares(base.filter(([c, r]) => (c + r) % 2 === 1), s));
  add("dark", dark, squares(base.filter(([c, r]) => c % 2 === 1 && r % 2 === 1), s));
  if (hole.size > 0) {
    const edge = base.filter(
      ([c, r]) =>
        [key([c + 1, r]), key([c - 1, r]), key([c, r + 1]), key([c, r - 1])].some((k) =>
          hole.has(k),
        ) && (c * 3 + r * 5) % 4 !== 0,
    );
    add("torn-edge", "leak", squares(edge, s));
    add("exposed-secret", "canary", squares([[cx, top + Math.floor(height / 2)]], s));
  }
  if (state === "patched" || state === "partial") {
    const full = state === "patched";
    const w = (full ? Math.max(3, height) : 3) * s;
    const h = (full ? height : Math.max(1, height - 2)) * s;
    const x0 = (full ? cx - Math.floor(w / s / 2) : cx - 3) * s;
    const y0 = top * s;
    add("patch", full ? "intact-field" : "notice-field", `M${x0} ${y0}h${w}v${h}h-${w}z`);
    const k = Math.max(3, Math.floor(s / 4));
    const len = Math.max(4, Math.floor(s / 2));
    const stitches: string[] = [];
    const across = Math.max(2, Math.ceil((w - 2 * k) / (len * 1.8) - 0.5));
    for (let i = 0; i < across; i += 1) {
      const x = (x0 + k + ((w - 2 * k - len) * i) / (across - 1)).toFixed(1);
      stitches.push(`M${x} ${y0 + k}h${len}v2h-${len}z`);
      if (full) stitches.push(`M${x} ${y0 + h - k - 2}h${len}v2h-${len}z`);
    }
    const down = Math.max(2, Math.ceil((h - 2 * k) / (len * 1.8) - 0.5));
    for (let i = 0; i < down; i += 1) {
      const y = (y0 + k + ((h - 2 * k - len) * i) / (down - 1)).toFixed(1);
      stitches.push(`M${x0 + k} ${y}h2v${len}h-2z`);
      if (full) stitches.push(`M${x0 + w - k - 2} ${y}h2v${len}h-2z`);
    }
    add("stitches", "ink", stitches.join(" "));
  }
  return layers;
}

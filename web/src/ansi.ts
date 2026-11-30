export type AnsiStyle = {
  fg?: string;
  bg?: string;
  bold?: boolean;
};

// ESC-prefixed CSI, or a bare "[32m" when the ESC byte was stripped in transit.
// The bare form only accepts SGR ("m") sequences that are not closed by "]", so
// log text like "[Nest]", "[5m]", "[10s]" or "matrix[3J]" is left alone.
const ANSI_RE = /\x1b\[([0-9;?]*)([A-Za-z])|\[(\d[0-9;]*)m(?!\])/g;

const PALETTE = [
  "#2e3436", "#cc0000", "#4e9a06", "#c4a000",
  "#3465a4", "#75507b", "#06989a", "#d3d7cf",
  "#555753", "#ef2929", "#8ae234", "#fce94f",
  "#729fcf", "#ad7fa8", "#34e2e2", "#eeeeec",
];
const FG: Record<number, string> = Object.fromEntries([
  ...PALETTE.map((color, i) => [30 + i, color]),
  ...PALETTE.map((color, i) => [90 + i, color]),
]);
const BG: Record<number, string> = Object.fromEntries([
  ...PALETTE.map((color, i) => [40 + i, color]),
  ...PALETTE.map((color, i) => [100 + i, color]),
]);

export type AnsiSegment = { text: string; style: AnsiStyle };

function color256(n: number): string {
  if (n < 16) return PALETTE[n] ?? "";
  if (n >= 232) {
    const shade = 8 + (n - 232) * 10;
    return `rgb(${shade},${shade},${shade})`;
  }
  const c = n - 16;
  return `rgb(${Math.floor(c / 36) * 51},${Math.floor((c % 36) / 6) * 51},${(c % 6) * 51})`;
}

export function parseAnsi(input: string): AnsiSegment[] {
  const segments: AnsiSegment[] = [];
  let style: AnsiStyle = {};
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  ANSI_RE.lastIndex = 0;

  while ((match = ANSI_RE.exec(input)) !== null) {
    const text = input.slice(lastIndex, match.index);
    if (text) segments.push({ text, style: { ...style } });
    lastIndex = match.index + match[0].length;

    const params = match[1] ?? match[3] ?? "";
    const final = match[2] ?? (match[3] !== undefined ? "m" : "");
    if (final !== "m") continue; // strip other CSI sequences instead of showing escape bytes

    const codes = (params || "0").split(";").map((s) => parseInt(s, 10) || 0);
    for (let i = 0; i < codes.length; i += 1) {
      const code = codes[i];
      if (code === undefined) continue;
      if (code === 38 || code === 48) {
        const mode = codes[i + 1];
        const p2 = codes[i + 2];
        const p3 = codes[i + 3];
        const p4 = codes[i + 4];
        let color = "";
        if (mode === 5 && p2 !== undefined) {
          color = color256(p2);
          i += 2;
        } else if (mode === 2 && p2 !== undefined && p3 !== undefined && p4 !== undefined) {
          color = `rgb(${p2},${p3},${p4})`;
          i += 4;
        }
        if (color) style = code === 38 ? { ...style, fg: color } : { ...style, bg: color };
        continue;
      }
      if (code === 0) {
        style = {};
      } else if (code === 1) {
        style = { ...style, bold: true };
      } else if (code === 22) {
        const { bold: _b, ...rest } = style;
        style = rest;
      } else if (code === 39) {
        const { fg: _f, ...rest } = style;
        style = rest;
      } else if (code === 49) {
        const { bg: _b, ...rest } = style;
        style = rest;
      } else if (FG[code]) {
        style = { ...style, fg: FG[code] };
      } else if (BG[code]) {
        style = { ...style, bg: BG[code] };
      }
    }
    // Unlisted codes (italic, underline, blink, etc.) are ignored on purpose.
  }

  const tail = input.slice(lastIndex);
  if (tail) segments.push({ text: tail, style: { ...style } });
  if (segments.length === 0) segments.push({ text: input, style: {} });
  return segments;
}

/** The text a log line shows on screen, without any escape sequences. */
export function stripAnsi(input: string): string {
  return parseAnsi(input)
    .map((segment) => segment.text)
    .join("");
}

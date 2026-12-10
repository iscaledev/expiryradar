import { stripVTControlCharacters } from 'node:util';

export interface Progress {
  /** A finished step, kept above the bar. */
  note(line: string): void;
  /** How many steps the bar counts. */
  start(total: number): void;
  tick(): void;
  /** Erases everything drawn, before the report prints. */
  clear(): void;
  /** Leaves it on screen (an error follows). */
  stop(): void;
}

const WIDTH = 20;

/**
 * Live scan progress on a terminal: finished steps above a bar, `████░░░░ 12/40 · 3s`.
 * `out` null draws nothing (not a terminal, --no-progress, tls/domain).
 */
export function createProgress(
  out: { write(s: string): unknown; columns?: number } | null,
  now = Date.now,
): Progress {
  if (!out) return { note() {}, start() {}, tick() {}, clear() {}, stop() {} };
  const started = now();
  let lines = 0;
  let done = 0;
  let total = 0;
  // A wrapped line would break the erase; colour goes with the cut, which is rare.
  const fit = (s: string) => {
    const width = (out.columns || 80) - 1; // 0 when the terminal reports no size
    const plain = stripVTControlCharacters(s);
    return plain.length > width ? `${plain.slice(0, width - 1)}…` : s;
  };
  const bar = () => {
    const filled = total ? Math.round((done / total) * WIDTH) : 0;
    const count = total ? ` ${String(done)}/${String(total)}` : '';
    const secs = Math.floor((now() - started) / 1000);
    out.write(
      `\r\x1b[2K${fit(`${'█'.repeat(filled)}${'░'.repeat(WIDTH - filled)}${count} · ${String(secs)}s`)}`,
    );
  };
  const timer = setInterval(bar, 1000).unref(); // the seconds move during slow calls too
  bar();
  return {
    note(line) {
      out.write(`\r\x1b[2K${fit(line)}\n`);
      lines++;
      bar();
    },
    start(n) {
      total = n;
      bar();
    },
    tick() {
      done++;
      bar();
    },
    clear() {
      clearInterval(timer);
      // shortcut: lines already scrolled above the screen stay in the scrollback; fine for ~20 lines.
      out.write(`\r\x1b[2K${lines ? `\x1b[${String(lines)}A\x1b[J` : ''}`);
    },
    stop() {
      clearInterval(timer);
      out.write('\n');
    },
  };
}

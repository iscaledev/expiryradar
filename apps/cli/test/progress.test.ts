import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { stripVTControlCharacters } from 'node:util';
import { expect, it } from 'vitest';
import { createProgress } from '../src/progress.ts';

const terminal = (columns = 80) => {
  const out = { columns, text: '', write: (s: string) => (out.text += s) };
  return out;
};
/** What the screen shows: each \r\x1b[2K redraws the current line. */
const screen = (text: string) =>
  text
    .split('\n')
    .map((l) => stripVTControlCharacters(l.split('\r\x1b[2K').at(-1) ?? ''))
    .join('\n');

it('keeps finished steps above a bar that counts and shows the seconds', () => {
  let t = 0;
  const out = terminal();
  const p = createProgress(out, () => t);
  p.note('✓ AWS account 111111111111 · 2 regions');
  p.start(4);
  p.tick();
  t = 3_000;
  p.tick();
  p.note('✓ aws.acm.certificate');
  expect(screen(out.text)).toBe(
    '✓ AWS account 111111111111 · 2 regions\n✓ aws.acm.certificate\n██████████░░░░░░░░░░ 2/4 · 3s',
  );
  p.clear();
});

it('cuts lines to the terminal width so nothing wraps', () => {
  const out = terminal(20);
  const p = createProgress(out, () => 0);
  p.note('– aws.rds.engine  no access in eu-west-1, us-east-1');
  expect(screen(out.text).split('\n')[0]).toBe('– aws.rds.engine  …');
  p.clear();
  // A terminal that reports no size (0 columns) gets 80, not a cut on every line.
  const sizeless = terminal(0);
  createProgress(sizeless, () => 0).note('✓ aws.acm.certificate');
  expect(screen(sizeless.text).split('\n')[0]).toBe('✓ aws.acm.certificate');
});

it('erases every line it drew', () => {
  const out = terminal();
  const p = createProgress(out, () => 0);
  p.note('a');
  p.note('b');
  out.text = '';
  p.clear();
  expect(out.text).toBe('\r\x1b[2K\x1b[2A\x1b[J');
});

it('scan draws nothing when stderr is not a terminal', { timeout: 20_000 }, async () => {
  // A profile that does not exist: the scan fails at once, without AWS or the network.
  const main = fileURLToPath(new URL('../src/main.ts', import.meta.url));
  const { code, stderr } = await new Promise<{ code: number; stderr: string }>((resolve) => {
    execFile(
      process.execPath,
      [main, '--offline', '--profile', 'expiryradar-test-none'],
      {
        env: {
          ...process.env,
          AWS_CONFIG_FILE: '/nonexistent',
          AWS_SHARED_CREDENTIALS_FILE: '/nonexistent',
        },
      },
      (err, _stdout, stderr) => {
        resolve({ code: err ? Number(err.code) : 0, stderr });
      },
    );
  });
  expect(code).toBe(2);
  expect(stderr).toMatch(/^expiryradar: /);
  expect(stderr).not.toMatch(/[░✓]/);
});

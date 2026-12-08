import { execFile } from 'node:child_process';
import { createServer, type Server } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Report } from '../src/report.ts';

const main = fileURLToPath(new URL('../src/main.ts', import.meta.url));

const cli = (...args: string[]) =>
  new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    // --offline: tests never call expiry-radar.com.
    execFile(process.execPath, [main, ...args, '--offline'], (err, stdout, stderr) => {
      resolve({ code: err ? Number(err.code) : 0, stdout, stderr });
    });
  });

// Each case spawns the CLI (~1 s to start on a CI runner).
describe('expiryradar tls', { timeout: 20_000 }, () => {
  // A local endpoint the CLI must never reach: same SSRF rules as the product.
  let server: Server;
  let port = 0;
  let connections = 0;
  beforeAll(async () => {
    server = createServer((s) => {
      connections++;
      s.destroy();
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as { port: number }).port;
  });
  afterAll(() => {
    server.close();
  });

  it('reports internal destinations and disallowed ports instead of connecting', async () => {
    const { code, stdout } = await cli(
      'tls',
      `127.0.0.1:${String(port)}`,
      'example.com:22',
      '--json',
    );
    const report = JSON.parse(stdout) as Report;
    expect(report.findings.map((f) => [f.id, f.modifiers, f.severity])).toEqual([
      [`127.0.0.1:${String(port)}`, ['blocked_destination'], 'medium'],
      ['example.com:22', ['blocked_destination'], 'medium'],
    ]);
    expect(report.checks).toEqual([{ check: 'ext.tls.endpoint', region: null, status: 'ok' }]);
    expect(code).toBe(1);
    expect(connections).toBe(0);
  });

  it('says why in text output', async () => {
    const { stdout } = await cli('tls', `127.0.0.1:${String(port)}`, '--quiet');
    expect(stdout).toMatch(/MEDIUM\s+tls:endpoint\s+127\.0\.0\.1:\d+\s+blocked_destination/);
  });

  it('rejects bad input with exit 2', async () => {
    const cases = [['tls'], ['tls', 'example.com/path'], ['domain'], ['nope']];
    const results = await Promise.all(cases.map((args) => cli(...args)));
    results.forEach(({ code, stderr }, i) => {
      expect(code, cases[i]?.join(' ')).toBe(2);
      expect(stderr).toContain('Run expiryradar --help.');
    });
  });
});

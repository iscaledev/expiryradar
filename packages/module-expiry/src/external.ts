import { isIP } from 'node:net';
import { checkServerIdentity, connect } from 'node:tls';
import {
  DEFAULT_ALLOWED_PORTS,
  parseHost,
  resolvePublic,
  type CollectContext,
  type Collector,
  type ExternalTarget,
  type FindingDraft,
  type LookupFn,
  type VettedTarget,
} from '@expiry-radar/core';
import { Type, type TSchema } from 'typebox';

/** Network seams: ports come from ops config; lookup/fetch are swapped in tests. */
export interface NetOptions {
  allowedPorts?: readonly number[];
  lookup?: LookupFn;
  fetch?: typeof fetch;
}

const Nullable = <T extends TSchema>(t: T) => Type.Union([t, Type.Null()]);

function ext(
  collectorId: string,
  r: { type: string; id: string },
  d: Pick<FindingDraft, 'dueAt' | 'generation' | 'modifiers' | 'details'> &
    Partial<Pick<FindingDraft, 'severity'>>,
): FindingDraft {
  return { kind: 'expiry', collectorId, resourceRef: { provider: 'external', ...r }, ...d };
}

const targetsOf = (ctx: CollectContext, kind: ExternalTarget['kind']) =>
  (ctx.targets ?? []).filter((t) => t.kind === kind);

// ------------------------------------------------------------------ TLS endpoints

export interface TlsInfo {
  notAfter: Date;
  subject: string | null;
  issuer: string | null;
  fingerprint256: string;
  chainValid: boolean;
  chainError: string | null;
  hostnameMatch: boolean;
}

const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? null;

/** Handshake with the *vetted* address; SNI and identity checks use the hostname. */
export function probeTls(target: VettedTarget, port: number, timeoutMs = 8000): Promise<TlsInfo> {
  return new Promise((resolve, reject) => {
    const socket = connect({
      host: target.address,
      port,
      servername: isIP(target.hostname) ? undefined : target.hostname,
      rejectUnauthorized: false, // we report expired/invalid certs instead of failing on them
    });
    const timer = setTimeout(() => socket.destroy(new Error('TLS handshake timeout')), timeoutMs);
    socket.once('secureConnect', () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate();
      socket.end();
      if (!cert.valid_to) {
        reject(new Error('no peer certificate'));
        return;
      }
      resolve({
        notAfter: new Date(cert.valid_to),
        subject: first(cert.subject.CN),
        issuer: first(cert.issuer.O) ?? first(cert.issuer.CN),
        fingerprint256: cert.fingerprint256,
        chainValid: socket.authorized,
        chainError: socket.authorized ? null : String(socket.authorizationError),
        hostnameMatch: checkServerIdentity(target.hostname, cert) === undefined,
      });
    });
    socket.once('error', (err: Error) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export function tlsEndpointCollector(net: NetOptions = {}): Collector {
  return {
    id: 'ext.tls.endpoint',
    provider: 'external',
    regional: false,
    permissions: [],
    detailsSchema: Type.Object(
      {
        host: Type.String(),
        port: Type.Number(),
        subject: Nullable(Type.String()),
        issuer: Nullable(Type.String()),
        chainValid: Nullable(Type.Boolean()),
        chainError: Nullable(Type.String()),
        hostnameMatch: Nullable(Type.Boolean()),
        error: Nullable(Type.String()),
      },
      { additionalProperties: false },
    ),
    async *collect(ctx) {
      for (const t of targetsOf(ctx, 'tls')) {
        const port = t.port ?? 443;
        const ref = { type: 'tls:endpoint', id: `${t.host}:${String(port)}` };
        const empty = {
          subject: null,
          issuer: null,
          chainValid: null,
          chainError: null,
          hostnameMatch: null,
        };
        try {
          const vetted = await resolvePublic(t.host, port, {
            allowedPorts: net.allowedPorts ?? DEFAULT_ALLOWED_PORTS,
            lookup: net.lookup,
          });
          const info = await probeTls(vetted, port);
          yield ext(this.id, ref, {
            dueAt: info.notAfter,
            generation: info.fingerprint256, // a new certificate is a new generation
            modifiers: [
              ...(info.chainValid ? [] : ['chain_invalid']),
              ...(info.hostnameMatch ? [] : ['hostname_mismatch']),
            ],
            details: {
              host: t.host,
              port,
              subject: info.subject,
              issuer: info.issuer,
              chainValid: info.chainValid,
              chainError: info.chainError,
              hostnameMatch: info.hostnameMatch,
              error: null,
            },
          });
        } catch (err) {
          // Surface it instead of failing silently; resolves once the endpoint answers again.
          const blocked = (err as { name?: string }).name === 'SsrfBlocked';
          yield ext(this.id, ref, {
            dueAt: null,
            generation: 'unreachable',
            modifiers: [blocked ? 'blocked_destination' : 'unreachable'],
            severity: 'medium',
            details: {
              host: t.host,
              port,
              ...empty,
              error: blocked ? (err as Error).message : 'connection failed',
            },
          });
        }
      }
    },
  };
}

// ------------------------------------------------------------------ Domains (RDAP)

const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const DAY = 86_400_000;
// ponytail: per-process caches. Fine for one worker; move to Postgres if workers scale out.
let bootstrap: { at: number; servers: Map<string, string> } | undefined;
const results = new Map<string, { at: number; draft: FindingDraft }>();

async function rdapServer(tld: string, doFetch: typeof fetch) {
  if (!bootstrap || Date.now() - bootstrap.at > DAY) {
    const res = await doFetch(BOOTSTRAP_URL, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`IANA RDAP bootstrap: HTTP ${String(res.status)}`);
    const json = (await res.json()) as { services: [string[], string[]][] };
    const servers = new Map<string, string>();
    for (const [tlds, urls] of json.services) {
      const url = urls.find((u) => u.startsWith('https://'));
      if (url)
        for (const t of tlds) servers.set(t.toLowerCase(), url.endsWith('/') ? url : `${url}/`);
    }
    bootstrap = { at: Date.now(), servers };
  }
  return bootstrap.servers.get(tld);
}

/** Test seam: forget cached bootstrap/results. */
export function resetRdapCache() {
  bootstrap = undefined;
  results.clear();
}

export function rdapDomainCollector(net: NetOptions = {}): Collector {
  return {
    id: 'ext.domain.rdap',
    provider: 'external',
    regional: false,
    permissions: [],
    detailsSchema: Type.Object(
      {
        domain: Type.String(),
        rdapServer: Nullable(Type.String()),
        status: Type.Array(Type.String()),
        error: Nullable(Type.String()),
      },
      { additionalProperties: false },
    ),
    async *collect(ctx) {
      const doFetch = net.fetch ?? fetch;
      for (const t of targetsOf(ctx, 'domain')) {
        const domain = parseHost(t.host); // lower-cased, IDN -> punycode
        const cached = results.get(domain);
        if (cached && Date.now() - cached.at < DAY / 2) {
          yield cached.draft;
          continue;
        }
        const ref = { type: 'domain', id: domain };
        const base = { domain, rdapServer: null, status: [] as string[], error: null };
        const server = await rdapServer(domain.split('.').pop() ?? '', doFetch);
        let d: FindingDraft;
        if (!server) {
          d = ext(this.id, ref, {
            dueAt: null,
            generation: 'rdap_unsupported',
            modifiers: ['rdap_unsupported'], // TLD has no RDAP service: say so, don't guess
            severity: 'info',
            details: { ...base, error: 'TLD has no RDAP service in the IANA bootstrap registry' },
          });
        } else {
          const res = await doFetch(`${server}domain/${domain}`, {
            headers: { accept: 'application/rdap+json' },
            signal: AbortSignal.timeout(10_000),
          });
          if (res.status === 404) {
            d = ext(this.id, ref, {
              dueAt: null,
              generation: 'not_registered',
              modifiers: ['not_registered'],
              severity: 'medium',
              details: { ...base, rdapServer: server, error: 'domain not found in registry' },
            });
          } else if (!res.ok) {
            // 429 / 5xx: fail this run (retried next scan) rather than hammering the registry.
            throw Object.assign(new Error(`RDAP ${server}: HTTP ${String(res.status)}`), {
              name: res.status === 429 ? 'TooManyRequests' : 'RdapError',
            });
          } else {
            const json = (await res.json()) as {
              events?: { eventAction?: string; eventDate?: string }[];
              status?: string[];
            };
            const exp = json.events?.find((e) => e.eventAction === 'expiration')?.eventDate;
            const details = { ...base, rdapServer: server, status: json.status ?? [] };
            d = exp
              ? ext(this.id, ref, { dueAt: new Date(exp), generation: exp, modifiers: [], details })
              : ext(this.id, ref, {
                  dueAt: null,
                  generation: 'expiry_not_published',
                  modifiers: ['expiry_not_published'],
                  severity: 'info',
                  details: { ...details, error: 'registry does not publish an expiration date' },
                });
          }
          await new Promise((r) => setTimeout(r, 500)); // be polite to registries
        }
        results.set(domain, { at: Date.now(), draft: d });
        yield d;
      }
    },
  };
}

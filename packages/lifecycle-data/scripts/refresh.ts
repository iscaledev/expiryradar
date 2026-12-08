// Compares the curated dataset with (1) the official AWS source pages and (2) endoflife.date,
// and prints a diff for human review. Never writes or commits anything; exit 1 = needs review.
import { records, type LifecycleRecord } from '../src/index.ts';

const EOL_PRODUCTS: Record<string, string> = {
  eks: 'amazon-eks',
  postgres: 'amazon-rds-postgresql',
  mysql: 'amazon-rds-mysql',
  'aurora-postgresql': 'amazon-aurora-postgresql',
  'aurora-mysql': 'amazon-aurora-mysql',
  lambda: 'aws-lambda',
};

interface EolCycle {
  cycle: string;
  eol?: string | boolean;
  support?: string | boolean;
  extendedSupport?: string | boolean;
}

/** Reviewed disagreements. The official AWS page wins over endoflife.date. */
const ACCEPTED: Record<string, string> = {
  'lambda nodejs4.3-edge blockUpdate': 'AWS runtimes table says Apr 30, 2019',
  'aurora-mysql 8.4': 'AWS publishes only an approximate end date ("April 2032")',
};

const AURORA_MYSQL: Record<string, string> = { '1': '5.6', '2': '5.7', '3': '8.0' };
const today = new Date().toISOString().slice(0, 10);

const MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

/** Date spellings used across AWS docs tables. */
function spellings(iso: string) {
  const [y, m, d] = iso.split('-').map(Number) as [number, number, number];
  const month = MONTHS[m - 1] ?? '';
  const short = month.slice(0, 3);
  return [
    `${month} ${String(d)}, ${String(y)}`,
    `${String(d)} ${month} ${String(y)}`,
    `${String(d).padStart(2, '0')} ${month} ${String(y)}`,
    `${String(d)} ${month}, ${String(y)}`,
    `${short} ${String(d)}, ${String(y)}`,
    `${String(m)}/${String(d)}/${String(y)}`, // ElastiCache tables
    iso,
  ];
}

const pageText = new Map<string, Promise<string>>();
const fetchText = (url: string) => {
  if (!pageText.has(url)) {
    pageText.set(
      url,
      fetch(url)
        .then((r) => r.text())
        .then((t) => t.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')),
    );
  }
  return pageText.get(url) ?? Promise.resolve('');
};

const dateFields = (r: LifecycleRecord) =>
  (['standardSupportEnd', 'extendedSupportEnd', 'blockCreate', 'blockUpdate'] as const).flatMap(
    (k) => (r[k] ? [[k, r[k]] as const] : []),
  );

const findings: string[] = [];

// 1. Every dated value must still appear on its official source page.
for (const r of records) {
  const text = await fetchText(r.sourceUrl);
  for (const [field, iso] of dateFields(r)) {
    if (!spellings(iso).some((s) => text.includes(s))) {
      findings.push(
        `[aws-docs] ${r.product} ${r.cycle} ${field}=${iso} not found on ${r.sourceUrl}`,
      );
    }
  }
}

// 2. Cross-check with endoflife.date (secondary source; disagreements need a human look).
for (const [product, slug] of Object.entries(EOL_PRODUCTS)) {
  const cycles = (await (
    await fetch(`https://endoflife.date/api/${slug}.json`)
  ).json()) as EolCycle[];
  const ours = records.filter((r) => r.product === product);
  const seen = new Set<string>();
  for (const c of cycles) {
    // RDS MySQL lists minor versions (8.4.9); Aurora MySQL uses Aurora majors (3 = MySQL 8.0).
    const cycle =
      product === 'mysql'
        ? c.cycle.split('.').slice(0, 2).join('.')
        : product === 'aurora-mysql'
          ? (AURORA_MYSQL[c.cycle] ?? c.cycle)
          : c.cycle;
    if (seen.has(cycle)) continue;
    seen.add(cycle);
    const r = ours.find((x) => x.cycle === cycle);
    const expected =
      product === 'lambda'
        ? { standardSupportEnd: c.support, blockUpdate: c.eol }
        : { standardSupportEnd: c.eol, extendedSupportEnd: c.extendedSupport };
    // Fully retired EKS/RDS cycles are force-upgraded by AWS, so they can't be running anymore.
    // Lambda keeps running deprecated runtimes forever: every runtime must be in the dataset.
    const finalDate = [c.extendedSupport, c.eol].find((v) => typeof v === 'string');
    if (!r && product !== 'lambda' && typeof finalDate === 'string' && finalDate < today) continue;
    if (!r && ACCEPTED[`${product} ${cycle}`]) continue;
    if (!r) {
      findings.push(
        `[endoflife] ${product} ${cycle} missing from dataset (${JSON.stringify(expected)})`,
      );
      continue;
    }
    for (const [k, v] of Object.entries(expected)) {
      const mine = r[k as keyof LifecycleRecord];
      if (typeof v === 'string' && v !== mine && !ACCEPTED[`${product} ${cycle} ${k}`]) {
        findings.push(
          `[endoflife] ${product} ${cycle} ${k}: dataset=${String(mine)} endoflife=${v}`,
        );
      }
    }
  }
}

if (findings.length) {
  console.log(`${String(findings.length)} difference(s) to review:\n${findings.join('\n')}`);
  process.exit(1);
}
console.log('Dataset matches AWS docs and endoflife.date.');

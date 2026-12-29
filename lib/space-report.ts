import { readLines } from 'https://deno.land/std@0.201.0/io/mod.ts';

type GroupStats = {
  events: number;
  bytes: number;
  oldest: number;
  newest: number;
};

const encoder = new TextEncoder();
const defaultTopN = 25;

const parseTopN = (): number => {
  const arg = Deno.args.find((value) => value.startsWith('--top='));
  if (!arg) return defaultTopN;

  const raw = arg.split('=')[1];
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid --top value: ${raw}`);
  }
  return parsed;
};

const ensureGroup = (groups: Map<string, GroupStats>, key: string): GroupStats => {
  const existing = groups.get(key);
  if (existing) return existing;

  const created: GroupStats = {
    events: 0,
    bytes: 0,
    oldest: Number.POSITIVE_INFINITY,
    newest: 0,
  };
  groups.set(key, created);
  return created;
};

const updateGroup = (group: GroupStats, createdAt: number, bytes: number): void => {
  group.events += 1;
  group.bytes += bytes;
  if (createdAt < group.oldest) group.oldest = createdAt;
  if (createdAt > group.newest) group.newest = createdAt;
};

const bytesHuman = (bytes: number): string => {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
};

const percent = (part: number, whole: number): string => {
  if (whole === 0) return '0.00%';
  return `${((part / whole) * 100).toFixed(2)}%`;
};

const formatTimestamp = (unixSeconds: number): string => {
  if (!Number.isFinite(unixSeconds) || unixSeconds <= 0) return 'n/a';
  return new Date(unixSeconds * 1000).toISOString();
};

const sortedByBytes = (groups: Map<string, GroupStats>): Array<[string, GroupStats]> => {
  return Array.from(groups.entries()).sort((a, b) => b[1].bytes - a[1].bytes);
};

const printSection = (
  title: string,
  groups: Map<string, GroupStats>,
  totalBytes: number,
  topN: number,
): void => {
  console.log('');
  console.log(`== ${title} ==`);
  const entries = sortedByBytes(groups).slice(0, topN);

  if (entries.length === 0) {
    console.log('(no events)');
    return;
  }

  console.log(
    'key'.padEnd(66) +
      'events'.padStart(10) +
      'bytes'.padStart(14) +
      'share'.padStart(10) +
      'avg/event'.padStart(12),
  );
  console.log('-'.repeat(112));

  for (const [key, stats] of entries) {
    const avg = stats.events === 0 ? 0 : Math.round(stats.bytes / stats.events);
    console.log(
      key.slice(0, 64).padEnd(66) +
        String(stats.events).padStart(10) +
        bytesHuman(stats.bytes).padStart(14) +
        percent(stats.bytes, totalBytes).padStart(10) +
        bytesHuman(avg).padStart(12),
    );
  }
};

const main = async (): Promise<void> => {
  const topN = parseTopN();

  if (Deno.isatty(Deno.stdin.rid)) {
    console.error('Expected JSONL from stdin.');
    console.error('Usage: strfry export | deno run space-report.ts [--top=25]');
    Deno.exit(1);
  }

  let totalEvents = 0;
  let totalBytes = 0;
  let oldest = Number.POSITIVE_INFINITY;
  let newest = 0;
  let parseErrors = 0;

  const byKind = new Map<string, GroupStats>();
  const byAuthor = new Map<string, GroupStats>();

  for await (const line of readLines(Deno.stdin)) {
    if (line.length === 0) continue;

    let event: Record<string, unknown>;
    try {
      event = JSON.parse(line);
    } catch {
      parseErrors += 1;
      continue;
    }

    const kind = Number(event.kind);
    const createdAt = Number(event.created_at);
    const pubkey = typeof event.pubkey === 'string' ? event.pubkey : '(missing pubkey)';
    const bytes = encoder.encode(line).length + 1; // approximate persisted jsonl size

    totalEvents += 1;
    totalBytes += bytes;
    if (createdAt < oldest) oldest = createdAt;
    if (createdAt > newest) newest = createdAt;

    updateGroup(ensureGroup(byKind, Number.isFinite(kind) ? String(kind) : '(invalid kind)'), createdAt, bytes);
    updateGroup(ensureGroup(byAuthor, pubkey), createdAt, bytes);
  }

  console.log('strfry space usage report');
  console.log('=========================');
  console.log(`events scanned: ${totalEvents}`);
  console.log(`estimated jsonl bytes: ${totalBytes} (${bytesHuman(totalBytes)})`);
  console.log(`oldest event: ${formatTimestamp(oldest)}`);
  console.log(`newest event: ${formatTimestamp(newest)}`);
  if (parseErrors > 0) {
    console.log(`parse errors (ignored): ${parseErrors}`);
  }

  printSection('Top kinds by bytes', byKind, totalBytes, topN);
  printSection('Top authors by bytes', byAuthor, totalBytes, topN);
};

await main();

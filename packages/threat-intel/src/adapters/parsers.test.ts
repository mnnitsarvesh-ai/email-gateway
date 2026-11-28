import { describe, expect, it } from 'vitest';
import { FakeHttp } from '../testing.test-support';
import { CsvParser, type CsvRecord } from './csv-parser';
import { parseStixPattern } from './stix-pattern';
import { lines, parseJson, readBody, streamGet, textChunks } from './stream';

async function* chunksOf(...parts: Array<string | Buffer>): AsyncGenerator<Buffer> {
  for (const p of parts)
    yield await Promise.resolve(Buffer.isBuffer(p) ? p : Buffer.from(p, 'utf8'));
}

async function allLines(max: number, ...parts: Array<string | Buffer>) {
  const out: string[] = [];
  for await (const line of lines(chunksOf(...parts), max))
    out.push(line.tooLong ? 'TOO_LONG' : line.text);
  return out;
}

describe('lines (bounded)', () => {
  it('splits LF and CRLF across chunks, strips a BOM, keeps a final line without LF', async () => {
    expect(await allLines(100, '﻿a.test\r\nb.te', 'st\nc.test')).toEqual([
      'a.test',
      'b.test',
      'c.test',
    ]);
    expect(await allLines(100, 'x\n\ny\n')).toEqual(['x', '', 'y']);
  });

  it('reports an over-long line once and discards it up to the next LF', async () => {
    const long = 'z'.repeat(50);
    expect(await allLines(10, `ok\n${long.slice(0, 20)}`, `${long.slice(20)}\nafter\n`)).toEqual([
      'ok',
      'TOO_LONG',
      'after',
    ]);
    expect(await allLines(10, 'q'.repeat(30))).toEqual(['TOO_LONG']);
  });

  it('keeps multi-byte characters split across chunks intact', async () => {
    const bytes = Buffer.from('bücher.test\n', 'utf8');
    expect(await allLines(100, bytes.subarray(0, 2), bytes.subarray(2))).toEqual(['bücher.test']);
    const out: string[] = [];
    for await (const t of textChunks(chunksOf(bytes.subarray(0, 2), bytes.subarray(2))))
      out.push(t);
    expect(out.join('')).toBe('bücher.test\n');
  });
});

describe('readBody / parseJson / streamGet', () => {
  it('reads within the cap and refuses beyond it (too_large)', async () => {
    const http = FakeHttp.of({ 'https://feeds.ti-feed.test/doc': { body: ['{"a":', '1}'] } });
    const ok = await http.fetch({ url: 'https://feeds.ti-feed.test/doc' }, async (r) =>
      parseJson(await readBody(r, 100)),
    );
    expect(ok).toMatchObject({ outcome: 'succeeded', value: { a: 1 } });
    await expect(
      http.fetch({ url: 'https://feeds.ti-feed.test/doc' }, (r) => readBody(r, 3)),
    ).rejects.toMatchObject({ code: 'too_large' });
    expect(() => parseJson(Buffer.from('{nope'))).toThrow(/parse_error/);
    expect(() => parseJson(Buffer.from('['.repeat(200_000)))).toThrow(/parse_error/);
  });

  it('bridges the callback to an iterator with back-pressure and returns the result', async () => {
    const http = FakeHttp.of({ 'https://feeds.ti-feed.test/s': { body: 'a\nb\nc\n' } });
    let produced = 0;
    const stream = streamGet<string>(
      http,
      { url: 'https://feeds.ti-feed.test/s' },
      async (r, emit) => {
        for await (const line of lines(r.body, 100)) {
          produced += 1;
          await emit(line.text);
        }
      },
    );
    const first = await stream.next();
    expect(first.value).toBe('a');
    // One item in flight at most: the producer waits for the consumer.
    expect(produced).toBeLessThanOrEqual(2);
    const rest: string[] = [];
    let step = await stream.next();
    while (!step.done) {
      rest.push(step.value);
      step = await stream.next();
    }
    expect(rest).toEqual(['b', 'c']);
    expect(step.value).toMatchObject({ outcome: 'succeeded' });
  });

  it('aborts the request when the consumer stops early and re-throws producer errors', async () => {
    const http = FakeHttp.of({ 'https://feeds.ti-feed.test/s': { body: ['a\n', 'b\n', 'c\n'] } });
    const stream = streamGet<string>(
      http,
      { url: 'https://feeds.ti-feed.test/s' },
      async (r, emit) => {
        for await (const line of lines(r.body, 100)) await emit(line.text);
      },
    );
    for await (const item of stream) {
      expect(item).toBe('a');
      break;
    }
    expect(http.requests[0]?.signal?.aborted).toBe(true);
    const failing = streamGet<string>(http, { url: 'https://feeds.ti-feed.test/s' }, () =>
      Promise.reject(new Error('bad feed')),
    );
    await expect(failing.next()).rejects.toThrow('bad feed');
  });
});

/** Parses a whole text in one push and in every 1..7-char chunking; all must agree. */
function parseAll(text: string, options = { delimiter: ',', quote: '"' }): CsvRecord[] {
  const whole = new CsvParser(options);
  const expected = [...whole.push(text), ...whole.end()];
  for (let size = 1; size <= 7; size += 1) {
    const parser = new CsvParser(options);
    const records: CsvRecord[] = [];
    for (let i = 0; i < text.length; i += size)
      records.push(...parser.push(text.slice(i, i + size)));
    records.push(...parser.end());
    expect(records, `chunk size ${size}`).toEqual(expected);
  }
  return expected;
}

describe('CsvParser (RFC 4180, bounded)', () => {
  it('parses plain, quoted, doubled-quote and multi-line fields with LF and CRLF', () => {
    expect(
      parseAll('value,type\r\nevil.test,domain\n"a,b.test","x ""q"" y"\n"multi\nline",z\n'),
    ).toEqual([
      { fields: ['value', 'type'] },
      { fields: ['evil.test', 'domain'] },
      { fields: ['a,b.test', 'x "q" y'] },
      { fields: ['multi\nline', 'z'] },
    ]);
  });

  it('keeps empty fields, skips blank lines, accepts a final record without newline', () => {
    expect(parseAll('a,,c\n\n\n,\nlast')).toEqual([
      { fields: ['a', '', 'c'] },
      { fields: ['', ''] },
      { fields: ['last'] },
    ]);
    expect(parseAll('""\n')).toEqual([{ fields: [''] }]);
  });

  it('honours another delimiter and quote', () => {
    expect(parseAll("a;'b;c'\n", { delimiter: ';', quote: "'" })).toEqual([
      { fields: ['a', 'b;c'] },
    ]);
    expect(parseAll('a\tb\n', { delimiter: '\t', quote: '"' })).toEqual([{ fields: ['a', 'b'] }]);
  });

  it('reports malformed records and resynchronizes at the next record', () => {
    expect(parseAll('ab"c,d\n"x"y,z\nok,1\n')).toEqual([
      { error: 'malformed' },
      { error: 'malformed' },
      { fields: ['ok', '1'] },
    ]);
    expect(parseAll('"never closed\nstill,inside\n')).toEqual([{ error: 'malformed' }]);
  });

  it('bounds record length and field count (too_long) without splitting quoted newlines', () => {
    const parser = new CsvParser({ delimiter: ',', quote: '"', maxRecordChars: 20, maxFields: 4 });
    const records = [
      ...parser.push(`${'x'.repeat(30)}\n"${'y'.repeat(25)}\nstill quoted",q\na,b,c,d,e\nfine,1\n`),
      ...parser.end(),
    ];
    expect(records).toEqual([
      { error: 'too_long' },
      { error: 'too_long' },
      { error: 'too_long' },
      { fields: ['fine', '1'] },
    ]);
    expect(() => new CsvParser({ delimiter: ',', quote: ',' })).toThrow();
    expect(() => new CsvParser({ delimiter: ',,', quote: '"' })).toThrow();
  });

  it('survives pseudo-random input without throwing and with bounded records', () => {
    let seed = 7;
    const rand = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
    const alphabet = ['a', 'b', ',', '"', '\n', '\r', ' ', 'é'];
    for (let round = 0; round < 50; round += 1) {
      const text = Array.from(
        { length: 400 },
        () => alphabet[Math.floor(rand() * alphabet.length)],
      ).join('');
      const parser = new CsvParser({
        delimiter: ',',
        quote: '"',
        maxRecordChars: 64,
        maxFields: 8,
      });
      const records = [...parser.push(text), ...parser.end()];
      for (const r of records) {
        if ('fields' in r) {
          expect(r.fields.length).toBeLessThanOrEqual(8);
          expect(r.fields.join('').length).toBeLessThanOrEqual(64);
        }
      }
    }
  });
});

describe('parseStixPattern (TI10 subset)', () => {
  it('parses single and OR-joined comparisons of every supported path', () => {
    expect(parseStixPattern("[url:value = 'http://phish.ti-feed.test/login']")).toEqual({
      ok: true,
      values: [{ type: 'url', value: 'http://phish.ti-feed.test/login' }],
      rejected: [],
    });
    const sha = 'a'.repeat(64);
    expect(
      parseStixPattern(
        `[domain-name:value = 'bad.ti-feed.test' OR ipv4-addr:value = '198.51.100.7'] OR ([ipv4-addr:value = '198.51.100.0/24'] OR [ipv6-addr:value = '2001:db8::1']) OR [file:hashes.'SHA-256' = '${sha}'] OR [email-addr:value = 'x@bad.ti-feed.test']`,
      ),
    ).toEqual({
      ok: true,
      values: [
        { type: 'domain', value: 'bad.ti-feed.test' },
        { type: 'ip', value: '198.51.100.7' },
        { type: 'cidr', value: '198.51.100.0/24' },
        { type: 'ip', value: '2001:db8::1' },
        { type: 'file_sha256', value: sha },
        { type: 'email', value: 'x@bad.ti-feed.test' },
      ],
      rejected: [],
    });
    expect(parseStixPattern("[url:value = 'it\\'s.test']")).toMatchObject({
      values: [{ value: "it's.test" }],
    });
  });

  it('refuses everything outside the subset', () => {
    for (const pattern of [
      "[domain-name:value = 'a.test' AND url:value = 'http://b.test/']",
      "[domain-name:value = 'a.test'] AND [url:value = 'http://b.test/']",
      "[domain-name:value = 'a.test'] FOLLOWEDBY [url:value = 'http://b.test/']",
      "[domain-name:value = 'a.test'] WITHIN 300 SECONDS",
      "[domain-name:value != 'a.test']",
      "[domain-name:value MATCHES '^a']",
      "[process:name = 'evil.exe']",
      "[domain-name:value = 'unterminated]",
      "domain-name:value = 'a.test'",
      '',
      `[domain-name:value = '${'a'.repeat(5000)}']`,
      Array.from({ length: 51 }, (_, i) => `[domain-name:value = 'd${i}.test']`).join(' OR '),
      `${'('.repeat(10)}[domain-name:value = 'a.test']${')'.repeat(10)}`,
    ]) {
      expect(parseStixPattern(pattern), pattern.slice(0, 60)).toEqual({
        ok: false,
        reason: 'unsupported_pattern',
      });
    }
  });

  it('reports MD5/SHA-1 hashes as unsupported_hash and keeps supported comparisons', () => {
    expect(parseStixPattern(`[file:hashes.MD5 = '${'b'.repeat(32)}']`)).toEqual({
      ok: false,
      reason: 'unsupported_hash',
    });
    expect(
      parseStixPattern(
        `[file:hashes.'SHA-1' = '${'c'.repeat(40)}' OR domain-name:value = 'ok.ti-feed.test']`,
      ),
    ).toEqual({
      ok: true,
      values: [{ type: 'domain', value: 'ok.ti-feed.test' }],
      rejected: ['unsupported_hash'],
    });
  });
});

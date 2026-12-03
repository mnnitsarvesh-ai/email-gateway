import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * The QR decoder child (step ATP-2 QR3) has the DLP extractor's isolation guarantees: its module
 * graph (our own modules, followed through relative imports) reaches only zxing-wasm, zod and the
 * contracts, imports no `child_process`, `worker_threads` or network module, uses no fs write API
 * and reads no environment beyond the selftest flag. The zxing-wasm reader bundle itself requires
 * nothing but its own shared module (its only network path, the default WASM loader, is never
 * used: the binary is handed over as `wasmBinary`).
 */
const ENTRY = resolve(__dirname, 'child.ts');
const ALLOWED_PACKAGES = new Set([
  '@email-gateway/security-contracts',
  'zxing-wasm',
  'zod',
  'node:crypto',
  'node:fs',
]);
const FORBIDDEN = [
  'child_process',
  'node:child_process',
  'worker_threads',
  'node:worker_threads',
  'node:net',
  'node:http',
  'node:https',
  'node:dns',
  'node:tls',
  'net',
  'http',
  'https',
  '@email-gateway/url-security',
  '@email-gateway/bec',
  '@anthropic-ai/sdk',
  'openai',
];
const FS_WRITE =
  /\b(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|mkdir|mkdirSync|mkdtemp|mkdtempSync|rm|rmSync|unlink|unlinkSync|rename|renameSync|copyFile|copyFileSync|cp|cpSync|symlink|truncate|open|openSync|chmod)\b/;

function importsOf(source: string): string[] {
  const specifiers = new Set<string>();
  for (const match of source.matchAll(
    /(?:import|export)\s+(?:type\s+)?(?:[^'"]*?\sfrom\s+)?['"]([^'"]+)['"]/g,
  )) {
    if (!/^\s*import\s+type\b/.test(match[0]) && !/^\s*export\s+type\b/.test(match[0]))
      specifiers.add(match[1]!);
  }
  for (const match of source.matchAll(/require(?:\.resolve)?\(\s*['"]([^'"]+)['"]\s*\)/g))
    specifiers.add(match[1]!);
  for (const match of source.matchAll(/import\(\s*['"]([^'"]+)['"]\s*\)/g))
    specifiers.add(match[1]!);
  return [...specifiers];
}

function graph(entry: string): { files: Map<string, string>; packages: Set<string> } {
  const files = new Map<string, string>();
  const packages = new Set<string>();
  const visit = (file: string) => {
    if (files.has(file)) return;
    const source = readFileSync(file, 'utf8');
    files.set(file, source);
    for (const specifier of importsOf(source)) {
      if (specifier.startsWith('.')) visit(`${resolve(dirname(file), specifier)}.ts`);
      else packages.add(specifier.replace(/^(@[^/]+\/[^/]+|[^@][^/]*).*$/, '$1'));
    }
  };
  visit(entry);
  return { files, packages };
}

describe('QR decoder child module graph (ATP-2 QR3)', () => {
  const { files, packages } = graph(ENTRY);

  it('reaches only the allowed packages: no child_process, no network, no url-security', () => {
    expect([...files.keys()].some((f) => f.endsWith('decoder/probe.ts'))).toBe(true);
    expect([...files.keys()].some((f) => f.endsWith('inspector/protocol.ts'))).toBe(true);
    expect(packages.has('zxing-wasm')).toBe(true);
    for (const pkg of packages) expect(ALLOWED_PACKAGES, pkg).toContain(pkg);
    for (const forbidden of FORBIDDEN) expect(packages.has(forbidden), forbidden).toBe(false);
  });

  it('uses no file write API and reads no environment beyond the selftest flag', () => {
    for (const [file, source] of files) {
      const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
      const fsImports = [
        ...code.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"]node:fs(?:\/promises)?['"]/g),
      ].flatMap((m) => m[1]!.split(',').map((s) => s.trim()));
      for (const name of fsImports) expect(FS_WRITE.test(name), `${file}: ${name}`).toBe(false);
      const envReads = [...code.matchAll(/process\.env\.([A-Z_]+)/g)].map((m) => m[1]);
      for (const name of envReads)
        expect(['EG_INSPECTOR_SELFTEST'], `${file}: ${String(name)}`).toContain(name);
    }
  });

  it('the zxing-wasm reader bundle requires no Node module (no fs, process or network access)', () => {
    const index = require.resolve('zxing-wasm/reader');
    const bundle = [index, join(dirname(index), '..', 'share.js')].map((f) =>
      readFileSync(f, 'utf8'),
    );
    const required = bundle.flatMap((code) =>
      [...code.matchAll(/require\(\s*["'`]([^"'`]+)["'`]\s*\)/g)].map((m) => m[1]!),
    );
    expect(required.every((r) => r.startsWith('.'))).toBe(true);
    for (const code of bundle) expect(code).not.toMatch(/child_process|worker_threads/);
  });
});

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * The analyzer child's module graph (step 4.6 X4; step ATP-3 SA1): followed through relative
 * imports from `analyzer-child.ts`, it reaches node built-ins and exactly ONE workspace package,
 * `@email-gateway/static-analysis` (whose own graph is pinned to node built-ins and relative files
 * by the package's tests). The child's permission model reads the package directory as its one
 * extra read root (child-runner.ts). No child_process (the `env` self-test probe requires it
 * lazily under the permission model, which refuses the spawn), no evaluation.
 */
const ENTRY = resolve(__dirname, 'analyzer-child.ts');
const WORKSPACE_PACKAGE = '@email-gateway/static-analysis';

function importsOf(source: string): string[] {
  const specifiers = new Set<string>();
  for (const match of source.matchAll(
    /^(?:import|export)\b[^;'"]*?\bfrom\s+['"]([^'"]+)['"]|^import\s+['"]([^'"]+)['"]/gm,
  )) {
    specifiers.add((match[1] ?? match[2]) as string);
  }
  return [...specifiers];
}

function graph(entry: string): { files: Map<string, string>; packages: Set<string> } {
  const files = new Map<string, string>();
  const packages = new Set<string>();
  const visit = (file: string): void => {
    if (files.has(file)) return;
    const source = readFileSync(file, 'utf8');
    files.set(file, source);
    for (const specifier of importsOf(source)) {
      if (specifier.startsWith('.')) visit(resolve(dirname(file), `${specifier}.ts`));
      else packages.add(specifier);
    }
  };
  visit(entry);
  return { files, packages };
}

describe('analyzer child module graph (step ATP-3 SA1)', () => {
  const { files, packages } = graph(ENTRY);

  it('reaches node built-ins and exactly one workspace package', () => {
    expect(files.size).toBeGreaterThanOrEqual(2);
    expect(packages).toContain(WORKSPACE_PACKAGE);
    for (const spec of packages) {
      expect(spec.startsWith('node:') || spec === WORKSPACE_PACKAGE, spec).toBe(true);
      expect(spec).not.toContain('child_process');
      expect(spec).not.toContain('worker_threads');
    }
    for (const file of files.keys()) {
      expect(file.startsWith(__dirname), `${file} leaves the static directory`).toBe(true);
    }
  });

  it('evaluates nothing', () => {
    for (const [file, source] of files) {
      expect(source, file).not.toMatch(
        /\beval\(|new Function\(|from 'node:vm'|require\('(node:)?vm'\)/,
      );
    }
  });
});

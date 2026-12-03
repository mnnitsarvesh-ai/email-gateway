# @email-gateway/static-analysis

The pure static analyzers of the sandbox (step 4.6 X4), shared since step ATP-3 ([design](../../docs/plan/steps/43-atp-static-analysis-depth.md) SA1, [ADR-0114](../../docs/architecture/adr/0114-static-analysis-in-the-round-url-attachment-depth.md)) by:

- the sandbox-controller's analyzer child (`sandbox-static/1`, asynchronous, opt-in; behaviour unchanged by the move), and
- the email-worker's attachment inspector child (in-round static analysis of attachments, archive members and URL downloads, SA2/SA10).

Node built-ins only, **no runtime dependencies** (a unit test pins the module graph to `node:*` and relative files and refuses `eval`, `new Function` and `vm`). Nothing executes, renders or evaluates a sample: the analyzers are pattern and structure parsers (PE/ELF headers and imports, CFB/OLE + MS-OVBA macro source, OOXML parts and relationships, PDF names and object streams, HTML/SVG, scripts, LNK, RTF, generic URL/IP/entropy/EICAR checks).

## API

- `analyzeSample(bytes, detectedType, options?)` → `AnalysisResult` (`v: 1`, `analyzerVersion`, `format`, `supported`, `findings: { code, count }[]`, bounded `facts`, `hosts`, `ips`, `tokens`). `options.bounds` may tighten `inflateTotalBytes`, `inflateEntryBytes` and `textBytes` (never widen; omitted or invalid values keep `ANALYSIS_BOUNDS`). Never throws for a property of the sample.
- `STATIC_SUPPORTED_TYPES`, `STATIC_FINDING_CODES` (⊆ `SANDBOX_FINDING_CODES`, tested), `ANALYZER_VERSION`, `ANALYSIS_BOUNDS`, `resolveBounds`.
- Helpers: `looksLikeMarkup`, `eicarTestString` (the EICAR string assembled at run time from parts; no file of the repository contains it), `hostOfAuthority`, `isCanonicalIpv4`, `CompoundFile`, `decompressOvba`, `entropy`, `latin1`, `countMatches`.
- `@email-gateway/static-analysis/test-support` (development and tests only): synthetic sample builders `buildPdf`, `buildDocx`, `buildZip`, `buildCfb`, `vbaStorage`, `buildPe`, `buildElf`, `buildLnk`, `compressOvba`, `rawContainer`.

A child that loads the package under Node's permission model needs the package directory (`realpath(dirname(require.resolve('@email-gateway/static-analysis/package.json')))`) as a read root and, when the package is reached through a `node_modules` link (pnpm workspace, `pnpm deploy`), that link too: Node's resolver reads `<link>/package.json` through the lookup path (the sandbox's `analyzerPackageRoots`). The email-worker's pools read the whole application and workspace roots already.

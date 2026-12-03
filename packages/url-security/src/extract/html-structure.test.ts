import { parse } from 'parse5';
import { describe, expect, it } from 'vitest';
import { extractMessageUrls } from './collect';
import { extractFromHtml } from './html';
import {
  addHtmlStructure,
  emptyHtmlStructure,
  hiddenByStyle,
  htmlStructureCodes,
  htmlStructureOf,
} from './html-structure';
import { EXTRACTOR_VERSION } from './types';

const structure = (html: string) => htmlStructureOf(parse(html));

describe('HTML-body structure (ATP-3 SA9)', () => {
  it('counts password inputs inside forms, external forms, scripts and remote images', () => {
    const s = structure(`
      <form action="https://collector.test/p"><input name=u><input type="Password" name=p></form>
      <form action="/relative"><input type=password></form>
      <input type=password>
      <script>var x = 1;</script><script src="https://cdn.test/a.js"></script>
      <img src="https://img.test/a.png"><img src="//img.test/b.png"><img src="cid:logo"><img src="data:image/png;base64,AA==">
      <p>Hello world</p>`);
    expect(s).toEqual({
      forms: 2,
      passwordInputs: 2,
      externalForms: 1,
      hiddenTextBlocks: 0,
      scripts: 2,
      remoteImages: 2,
      textChars: 10,
    });
    expect(htmlStructureCodes(s)).toEqual([
      'html.password_form',
      'html.external_form',
      'html.image_only',
      'html.script',
    ]);
  });

  it('counts outermost hidden blocks with at least 20 characters and keeps them out of the text', () => {
    const s = structure(`
      <div style="display:none">This text is hidden from the reader entirely <span style="opacity:0">nested hidden text here</span></div>
      <span style="font-size: 0px !important">tiny text that nobody can actually read</span>
      <span style="visibility:hidden">short</span>
      <span style="opacity:0.5">a perfectly visible block of text</span>
      <span style="font-size:px">another visible text</span>
      <style>.x{}</style><title>Ignored title</title>`);
    expect(s.hiddenTextBlocks).toBe(2);
    expect(s.textChars).toBe('aperfectlyvisibleblockoftextanothervisibletext'.length);
    expect(htmlStructureCodes(s)).toEqual(['html.hidden_text']);
    for (const [style, hidden] of [
      ['display: none', true],
      ['DISPLAY:NONE', true],
      ['visibility:collapse', true],
      ['font-size:0', true],
      ['font-size:0.0em', true],
      ['opacity:.0', true],
      ['opacity:0.01', false],
      ['font-size:10px', false],
      ['display:block', false],
      ['', false],
    ] as const) {
      expect(hiddenByStyle(style), style).toBe(hidden);
    }
  });

  it('flags an image-only body (< 40 visible characters and a remote image)', () => {
    expect(htmlStructureCodes(structure('<img src="https://img.test/x.png"><p>Click</p>'))).toEqual(
      ['html.image_only'],
    );
    expect(
      htmlStructureCodes(
        structure(
          `<img src="https://img.test/x.png"><p>${'Plenty of visible text. '.repeat(3)}</p>`,
        ),
      ),
    ).toEqual([]);
    expect(htmlStructureCodes(structure('<p>short</p>'))).toEqual([]);
    expect(htmlStructureCodes(emptyHtmlStructure())).toEqual([]);
  });

  it('adds structures with a cap', () => {
    const big = { ...emptyHtmlStructure(), textChars: 999_999, scripts: 1 };
    expect(addHtmlStructure(big, big)).toMatchObject({ textChars: 1_000_000, scripts: 2 });
  });

  it('is computed for body HTML parts only and summed over them (url-extract/3)', () => {
    expect(EXTRACTOR_VERSION).toBe('url-extract/3');
    expect(extractFromHtml('<script></script>').htmlStructure).toBeUndefined();
    expect(
      extractFromHtml('<script></script>', undefined, { structure: true }).htmlStructure,
    ).toMatchObject({ scripts: 1 });
    const result = extractMessageUrls([
      {
        kind: 'html',
        origin: 'body',
        content: '<form action="https://a.test/"><input type=password></form>',
      },
      { kind: 'html', origin: 'body', content: '<script></script>' },
      { kind: 'html', origin: 'attachment', content: '<script></script><script></script>' },
      { kind: 'text', origin: 'body', content: 'plain' },
    ]);
    expect(result.htmlStructure).toMatchObject({
      forms: 1,
      passwordInputs: 1,
      externalForms: 1,
      scripts: 1,
    });
    expect(
      extractMessageUrls([{ kind: 'text', origin: 'body', content: 'x' }]).htmlStructure,
    ).toBeNull();
  });
});

describe('document parts (ATP-3 SA6)', () => {
  it('extracts URLs of a document as source document, never rewritten, in attachment', () => {
    const result = extractMessageUrls([
      { kind: 'html', origin: 'body', content: '<a href="https://both.test/x">x</a>' },
      {
        kind: 'document',
        origin: 'attachment',
        content:
          'Invoice text https://doc-only.test/pay\nhttps://both.test/x\nhttps://link.test/annot',
      },
    ]);
    const byHost = Object.fromEntries(result.urls.map((u) => [u.url.host, u]));
    expect(byHost['doc-only.test']).toMatchObject({
      sources: { document: 1 },
      attachmentOnly: true,
      flags: ['url.from_document', 'url.in_attachment'],
    });
    expect(byHost['link.test']?.sources).toEqual({ document: 1 });
    expect(byHost['both.test']).toMatchObject({
      sources: { html_href: 1, document: 1 },
      attachmentOnly: false,
      flags: ['url.from_document'],
    });
    expect(result.sourceCounts).toEqual({ html_href: 1, document: 3 });
  });
});

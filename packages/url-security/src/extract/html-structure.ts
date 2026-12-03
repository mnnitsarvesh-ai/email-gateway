import type { DefaultTreeAdapterTypes } from 'parse5';

type Node = DefaultTreeAdapterTypes.Node;
type Element = DefaultTreeAdapterTypes.Element;

/**
 * HTML-body structure (step ATP-3 SA9, ADR-0114): counted over the parse5 tree of a **body** HTML
 * part (never attachments, QR or document text) in the url engine's extraction walk. Counts only:
 * no text, attribute value or URL leaves this module.
 *
 * - `passwordInputs`: `input[type=password]` inside a `form`;
 * - `externalForms`: forms whose `action` is an absolute http(s) (or protocol-relative) URL;
 * - `hiddenTextBlocks`: outermost elements hidden by inline style (`display:none`,
 *   `visibility:hidden`, `font-size:0`, `opacity:0`) holding ≥ 20 characters of text;
 * - `scripts`: `script` elements; `remoteImages`: `img` with an absolute http(s) `src`;
 * - `textChars`: visible non-whitespace text characters (outside `head`, `script`, `style`,
 *   `noscript`, `template`, `title` and hidden elements).
 */
export interface HtmlStructure {
  forms: number;
  passwordInputs: number;
  externalForms: number;
  hiddenTextBlocks: number;
  scripts: number;
  remoteImages: number;
  textChars: number;
}

/** Counts are capped here (contracts `URL_EVIDENCE_MAX_COUNT`). */
export const HTML_STRUCTURE_MAX_COUNT = 1_000_000;
/** Text a hidden element must hold to count as a hidden-text block. */
export const HIDDEN_TEXT_MIN_CHARS = 20;
/** Fewer visible characters than this with a remote image: `html.image_only`. */
export const IMAGE_ONLY_MAX_TEXT_CHARS = 40;

export const emptyHtmlStructure = (): HtmlStructure => ({
  forms: 0,
  passwordInputs: 0,
  externalForms: 0,
  hiddenTextBlocks: 0,
  scripts: 0,
  remoteImages: 0,
  textChars: 0,
});

const INVISIBLE = new Set(['head', 'script', 'style', 'noscript', 'template', 'title']);
const ZERO_NUMBER = /^(?:0+(?:\.0*)?|\.0+)$/;
const ZERO_LENGTH = /^(?:0+(?:\.0*)?|\.0+)(?:px|pt|em|rem|%|vw|vh)?$/;
const ABSOLUTE = /^\s*(?:https?:)?\/\/[^/\s]/i;

const attribute = (element: Element, name: string): string | undefined =>
  element.attrs.find((a) => a.name === name)?.value;

/** Inline style that hides the element's content. */
export function hiddenByStyle(style: string | undefined): boolean {
  if (!style) return false;
  for (const declaration of style.slice(0, 4096).split(';')) {
    const colon = declaration.indexOf(':');
    if (colon < 0) continue;
    const name = declaration.slice(0, colon).trim().toLowerCase();
    const value = declaration
      .slice(colon + 1)
      .replace(/!\s*important/i, '')
      .trim()
      .toLowerCase();
    if (name === 'display' && value === 'none') return true;
    if (name === 'visibility' && (value === 'hidden' || value === 'collapse')) return true;
    if (name === 'font-size' && ZERO_LENGTH.test(value)) return true;
    if (name === 'opacity' && ZERO_NUMBER.test(value)) return true;
  }
  return false;
}

/** Non-whitespace characters of an element's text, counted up to `limit`. */
function textLength(element: Element, limit: number): number {
  let count = 0;
  const stack: Node[] = [...element.childNodes];
  while (stack.length > 0 && count < limit) {
    const node = stack.pop() as Node;
    if (node.nodeName === '#text') {
      count += (node as DefaultTreeAdapterTypes.TextNode).value.replace(/\s+/g, '').length;
    } else if ('childNodes' in node) {
      stack.push(...node.childNodes);
    }
  }
  return Math.min(count, limit);
}

const cap = (value: number): number => Math.min(value, HTML_STRUCTURE_MAX_COUNT);

/** The structure counts of one parsed document (iterative walk, no recursion limit). */
export function htmlStructureOf(root: Node): HtmlStructure {
  const s = emptyHtmlStructure();
  const stack: { node: Node; hidden: boolean; invisible: boolean; inForm: boolean }[] = [
    { node: root, hidden: false, invisible: false, inForm: false },
  ];
  while (stack.length > 0) {
    const frame = stack.pop()!;
    const { node } = frame;
    let { hidden, invisible, inForm } = frame;
    if (node.nodeName === '#text') {
      if (!hidden && !invisible) {
        s.textChars = cap(
          s.textChars + (node as DefaultTreeAdapterTypes.TextNode).value.replace(/\s+/g, '').length,
        );
      }
      continue;
    }
    if ('tagName' in node) {
      const element = node;
      const tag = element.tagName;
      if (tag === 'form') {
        s.forms = cap(s.forms + 1);
        if (ABSOLUTE.test(attribute(element, 'action') ?? ''))
          s.externalForms = cap(s.externalForms + 1);
        inForm = true;
      } else if (tag === 'input') {
        if (inForm && (attribute(element, 'type') ?? '').trim().toLowerCase() === 'password')
          s.passwordInputs = cap(s.passwordInputs + 1);
      } else if (tag === 'script') {
        s.scripts = cap(s.scripts + 1);
      } else if (tag === 'img') {
        if (ABSOLUTE.test(attribute(element, 'src') ?? ''))
          s.remoteImages = cap(s.remoteImages + 1);
      }
      if (!hidden && hiddenByStyle(attribute(element, 'style'))) {
        hidden = true;
        if (textLength(element, HIDDEN_TEXT_MIN_CHARS) >= HIDDEN_TEXT_MIN_CHARS)
          s.hiddenTextBlocks = cap(s.hiddenTextBlocks + 1);
      }
      if (INVISIBLE.has(tag)) invisible = true;
    }
    const children: Node[] = 'childNodes' in node ? [...node.childNodes] : [];
    if (node.nodeName === 'template' && 'content' in node) children.push(node.content);
    for (let i = children.length - 1; i >= 0; i -= 1)
      stack.push({ node: children[i] as Node, hidden, invisible, inForm });
  }
  return s;
}

/** Sum of two structures (several body HTML parts), capped. */
export function addHtmlStructure(a: HtmlStructure, b: HtmlStructure): HtmlStructure {
  return {
    forms: cap(a.forms + b.forms),
    passwordInputs: cap(a.passwordInputs + b.passwordInputs),
    externalForms: cap(a.externalForms + b.externalForms),
    hiddenTextBlocks: cap(a.hiddenTextBlocks + b.hiddenTextBlocks),
    scripts: cap(a.scripts + b.scripts),
    remoteImages: cap(a.remoteImages + b.remoteImages),
    textChars: cap(a.textChars + b.textChars),
  };
}

export const HTML_STRUCTURE_CODES = [
  'html.password_form',
  'html.external_form',
  'html.hidden_text',
  'html.image_only',
  'html.script',
] as const;
export type HtmlStructureCode = (typeof HTML_STRUCTURE_CODES)[number];

/** The engine-level codes of the structure (SA9): `html.password_form` raises suspicious. */
export function htmlStructureCodes(s: HtmlStructure): HtmlStructureCode[] {
  const codes: HtmlStructureCode[] = [];
  if (s.passwordInputs > 0) codes.push('html.password_form');
  if (s.externalForms > 0) codes.push('html.external_form');
  if (s.hiddenTextBlocks > 0) codes.push('html.hidden_text');
  if (s.textChars < IMAGE_ONLY_MAX_TEXT_CHARS && s.remoteImages > 0) codes.push('html.image_only');
  if (s.scripts > 0) codes.push('html.script');
  return codes;
}

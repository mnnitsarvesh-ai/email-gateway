import { defaultTreeAdapter, parse, type DefaultTreeAdapterMap, type TreeAdapter } from 'parse5';

/**
 * parse5 with a complexity bound (step 14.1 CONTENT-01/02). parse5's tree construction walks the
 * stack of open elements for most tags, so hostile markup (about a megabyte of unclosed `<div>`,
 * or `<nobr><table>` pairs) costs quadratic time: minutes of a blocked event loop for one part.
 * The bound counts the elements created and the tree depth while parsing and aborts as soon as
 * either is exceeded, so a parse costs at most about `maxElements × maxDepth` steps whatever the
 * input size. 512 is the depth at which browsers stop nesting (Blink), and real mail stays far
 * below both limits.
 */

export interface HtmlParseLimits {
  /** Deepest element nesting accepted. */
  maxDepth: number;
  /** Elements created (the document's own `html`, `head`, `body` included). */
  maxElements: number;
}

export const DEFAULT_HTML_PARSE_LIMITS: HtmlParseLimits = { maxDepth: 512, maxElements: 50_000 };

/** The markup exceeded a {@link HtmlParseLimits} bound; nothing of it was parsed. */
export class HtmlTooComplexError extends Error {
  constructor(readonly reason: 'depth' | 'elements' | 'stack') {
    super(`HTML too complex to parse (${reason})`);
    this.name = 'HtmlTooComplexError';
  }
}

type Node = DefaultTreeAdapterMap['node'];

export function parseHtmlBounded(
  html: string,
  options: Partial<HtmlParseLimits> & { sourceCodeLocationInfo?: boolean } = {},
): DefaultTreeAdapterMap['document'] {
  const maxDepth = options.maxDepth ?? DEFAULT_HTML_PARSE_LIMITS.maxDepth;
  const maxElements = options.maxElements ?? DEFAULT_HTML_PARSE_LIMITS.maxElements;
  const depths = new WeakMap<object, number>();
  let elements = 0;
  const place = (parent: object, child: Node): void => {
    const depth = (depths.get(parent) ?? 0) + 1;
    if (depth > maxDepth) throw new HtmlTooComplexError('depth');
    depths.set(child, depth);
    // A template's content fragment sits at the template's depth (it is created before the
    // template is inserted, so it is placed here).
    if ('content' in child && child.content) depths.set(child.content, depth);
  };
  const treeAdapter: TreeAdapter<DefaultTreeAdapterMap> = {
    ...defaultTreeAdapter,
    createElement(tagName, namespaceURI, attrs) {
      elements += 1;
      if (elements > maxElements) throw new HtmlTooComplexError('elements');
      return defaultTreeAdapter.createElement(tagName, namespaceURI, attrs);
    },
    appendChild(parentNode, newNode) {
      place(parentNode, newNode);
      defaultTreeAdapter.appendChild(parentNode, newNode);
    },
    insertBefore(parentNode, newNode, referenceNode) {
      place(parentNode, newNode);
      defaultTreeAdapter.insertBefore(parentNode, newNode, referenceNode);
    },
  };
  try {
    return parse(html, {
      treeAdapter,
      sourceCodeLocationInfo: options.sourceCodeLocationInfo ?? false,
    });
  } catch (err) {
    if (err instanceof HtmlTooComplexError) throw err;
    // parse5 recursion on pathological markup (nested templates) overflows the stack.
    if (err instanceof RangeError) throw new HtmlTooComplexError('stack');
    throw err;
  }
}

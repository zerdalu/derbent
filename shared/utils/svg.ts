const ALLOWED_SVG_TAGS = new Set([
  "svg",
  "g",
  "path",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "rect",
  "defs",
  "lineargradient",
  "radialgradient",
  "stop",
  "clippath",
  "mask",
  "pattern",
  "symbol",
  "title",
  "desc",
]);

const ALLOWED_SVG_ATTRIBUTES = new Set([
  "xmlns",
  "xmlns:xlink",
  "version",
  "viewbox",
  "width",
  "height",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "d",
  "points",
  "fill",
  "fill-rule",
  "fill-opacity",
  "stroke",
  "stroke-width",
  "stroke-linecap",
  "stroke-linejoin",
  "stroke-miterlimit",
  "stroke-dasharray",
  "stroke-dashoffset",
  "stroke-opacity",
  "opacity",
  "transform",
  "gradientunits",
  "gradienttransform",
  "spreadmethod",
  "offset",
  "stop-color",
  "stop-opacity",
  "clip-path",
  "clip-rule",
  "mask",
  "maskunits",
  "maskcontentunits",
  "patternunits",
  "patterncontentunits",
  "patterntransform",
  "id",
  "preserveaspectratio",
  "vector-effect",
  "color",
  "display",
  "visibility",
  "shape-rendering",
  "aria-hidden",
  "aria-label",
  "role",
  "focusable",
]);

const ATTRIBUTE_PAIR_REGEX = /^\s+([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/;

function decodeNumericEntities(input: string): string {
  return input
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex: string) => {
      const codePoint = Number.parseInt(hex, 16);
      return Number.isSafeInteger(codePoint) && codePoint >= 0 && codePoint <= 0x10ffff
        ? String.fromCodePoint(codePoint)
        : "";
    })
    .replace(/&#([0-9]+);?/g, (_, dec: string) => {
      const codePoint = Number.parseInt(dec, 10);
      return Number.isSafeInteger(codePoint) && codePoint >= 0 && codePoint <= 0x10ffff
        ? String.fromCodePoint(codePoint)
        : "";
    });
}

function stripControlAndWhitespace(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code > 32 && code !== 127) {
      out += input[i] ?? "";
    }
  }
  return out;
}

const LOCAL_FRAGMENT_URL_EXACT_REGEX = /^url\(\s*['"]?#[a-zA-Z0-9_.-]+['"]?\s*\)$/i;
const SAFE_PAINT_URL_WITH_FALLBACK_REGEX =
  /^url\(\s*['"]?#[a-zA-Z0-9_.-]+['"]?\s*\)(?:\s+(?:none|currentcolor|transparent|[a-z]{3,20}|#[0-9a-f]{3,8}|rgba?\([0-9.,%\s/]+\)|hsla?\([0-9.,%\s/a-z]+\)))?$/i;

const FORBIDDEN_CSS_TOKENS = [
  "javascript:",
  "vbscript:",
  "data:",
  "image-set(",
  "cross-fade(",
  "element(",
  "expression(",
  "src(",
  "@import",
  "behavior:",
  "-moz-binding",
] as const;

function hasUnsafeAttributeValue(attrName: string, rawValue: string): boolean {
  // Disallow character entity references, CSS backslash escapes, and CSS comments in non-label SVG attributes
  // to prevent entity-encoded, CSS-escaped, or comment-split url()/scheme smuggling
  if (attrName !== "aria-label" && (rawValue.includes("&") || rawValue.includes("\\") || rawValue.includes("/*"))) {
    return true;
  }

  const decodedValue = decodeNumericEntities(rawValue);
  const normalized = stripControlAndWhitespace(decodedValue).toLowerCase();

  for (const token of FORBIDDEN_CSS_TOKENS) {
    if (normalized.includes(token)) {
      return true;
    }
  }

  // Strictly allow only local fragment references or 'none' for mask and clip-path
  if (attrName === "mask" || attrName === "clip-path") {
    const trimmed = decodedValue.trim();
    if (trimmed.toLowerCase() === "none") {
      return false;
    }
    return !LOCAL_FRAGMENT_URL_EXACT_REGEX.test(trimmed);
  }

  // Paint attributes (fill/stroke) may use a single local fragment url(#id) with optional color fallback;
  // no other attributes may contain url( at all (prevents unclosed trailing url( bypasses)
  if (normalized.includes("url(")) {
    if (attrName !== "fill" && attrName !== "stroke") {
      return true;
    }
    return !SAFE_PAINT_URL_WITH_FALLBACK_REGEX.test(decodedValue.trim());
  }

  return false;
}

function validateAttributes(rawAttrs: string): boolean {
  let remaining = rawAttrs;
  if (remaining.trim().length === 0) {
    return true;
  }

  // Attributes must be separated from the tag name by whitespace (blocks <svg/onload=...>)
  if (!/^\s/.test(remaining)) {
    return false;
  }

  while (remaining.trim().length > 0) {
    const match = ATTRIBUTE_PAIR_REGEX.exec(remaining);
    if (!match) {
      return false;
    }

    const attrName = (match[1] ?? "").toLowerCase();
    const attrValue = match[2] ?? match[3] ?? "";

    if (attrName.startsWith("on") || !ALLOWED_SVG_ATTRIBUTES.has(attrName)) {
      return false;
    }

    if (hasUnsafeAttributeValue(attrName, attrValue)) {
      return false;
    }

    remaining = remaining.slice(match[0].length);
  }

  return true;
}

/**
 * Validates SVG markup against malicious payloads (Stored XSS) using a strict tag and attribute allowlist.
 */
export function isSafeSvg(rawSvg: string): boolean {
  const trimmed = rawSvg.trim();
  if (trimmed.length === 0) {
    return false;
  }

  if (!/^<svg\b[\s\S]*<\/svg>$/i.test(trimmed)) {
    return false;
  }

  // Disallow comments, CDATA, doctype, entities, and processing instructions
  if (/<!|<!--|<\?/i.test(trimmed)) {
    return false;
  }

  const tagRegex = /<([^<>]+)>/g;
  const tagStack: string[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null = tagRegex.exec(trimmed);

  while (match !== null) {
    const betweenText = trimmed.slice(lastIndex, match.index);
    if (betweenText.includes("<") || betweenText.includes(">")) {
      return false;
    }

    if (betweenText.trim().length > 0) {
      const currentParent = tagStack[tagStack.length - 1];
      if (currentParent !== "title" && currentParent !== "desc") {
        return false;
      }
    }

    const inner = (match[1] ?? "").trim();
    if (inner.length === 0) {
      return false;
    }

    if (inner.startsWith("/")) {
      const closeMatch = /^\/([a-zA-Z][a-zA-Z0-9-]*)\s*$/.exec(inner);
      if (!closeMatch) {
        return false;
      }
      const closeTag = (closeMatch[1] ?? "").toLowerCase();
      if (!ALLOWED_SVG_TAGS.has(closeTag)) {
        return false;
      }

      const expectedTag = tagStack.pop();
      if (expectedTag !== closeTag) {
        return false;
      }

      // Root <svg> cannot close before the end of the document
      if (tagStack.length === 0 && tagRegex.lastIndex !== trimmed.length) {
        return false;
      }
    } else {
      const openMatch = /^([a-zA-Z][a-zA-Z0-9-]*)([\s\S]*?)(\/?)$/.exec(inner);
      if (!openMatch) {
        return false;
      }

      const openTag = (openMatch[1] ?? "").toLowerCase();
      const attrPart = openMatch[2] ?? "";
      const isSelfClosing = openMatch[3] === "/";

      if (!ALLOWED_SVG_TAGS.has(openTag)) {
        return false;
      }

      if (lastIndex === 0 && openTag !== "svg") {
        return false;
      }

      if (!validateAttributes(attrPart)) {
        return false;
      }

      if (!isSelfClosing) {
        tagStack.push(openTag);
      } else if (openTag === "svg" && tagRegex.lastIndex !== trimmed.length) {
        return false;
      }
    }

    lastIndex = tagRegex.lastIndex;
    match = tagRegex.exec(trimmed);
  }

  return lastIndex === trimmed.length && tagStack.length === 0;
}

export function sanitizeSvg(rawSvg: string | null | undefined): string | null {
  if (!rawSvg) {
    return null;
  }

  if (!isSafeSvg(rawSvg)) {
    return null;
  }

  return rawSvg.trim();
}

export type InlineMarkdownNode =
  | { kind: 'text' | 'strong' | 'em' | 'code' | 's'; text: string }
  | { kind: 'link'; text: string; href: string };

const escapePattern = /\\([!"#$%&'()*+,\-./:;<=>?@[\]\\^_`{|}~])/g;
const unescape = (text: string) => text.replace(escapePattern, '$1');

export function isHttpsLink(value: string): boolean {
  if (!value.startsWith('https://') || /[\s\\\u0000-\u001f\u007f]/u.test(value)) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && Boolean(url.hostname) && !url.username && !url.password;
  } catch { return false; }
}

// A deliberately small inline subset: no block syntax, raw HTML, or nested markup.
export function parseInlineMarkdown(input: string): InlineMarkdownNode[] {
  const tokens = /\\[!"#$%&'()*+,\-./:;<=>?@[\]\\^_`{|}~]|`((?:\\.|[^`\\\r\n])+)`|\[((?:\\.|[^\]\\\r\n])+)\]\(((?:\\.|[^()\\\r\n]|\([^()\r\n]*\))*)\)|\*\*((?:\\.|[^*\\\r\n])+)\*\*|~~((?:\\.|[^~\\\r\n])+)~~|(?<!\*)\*((?:\\.|[^*\\\r\n])+)\*(?!\*)/g;
  const nodes: InlineMarkdownNode[] = [];
  let offset = 0;
  const text = (value: string) => {
    if (!value) return;
    const previous = nodes.at(-1);
    if (previous?.kind === 'text') previous.text += value;
    else nodes.push({ kind: 'text', text: value });
  };
  for (const match of input.matchAll(tokens)) {
    const [raw, code, label, destination, strong, deleted, emphasis] = match;
    text(input.slice(offset, match.index));
    offset = match.index + raw.length;
    if (code !== undefined) nodes.push({ kind: 'code', text: unescape(code) });
    else if (label !== undefined) {
      const href = unescape(destination);
      if (isHttpsLink(href)) nodes.push({ kind: 'link', text: unescape(label), href });
      else text(unescape(label));
    } else if (strong !== undefined) nodes.push({ kind: 'strong', text: unescape(strong) });
    else if (deleted !== undefined) nodes.push({ kind: 's', text: unescape(deleted) });
    else if (emphasis !== undefined) nodes.push({ kind: 'em', text: unescape(emphasis) });
    else text(unescape(raw));
  }
  text(input.slice(offset));
  return nodes;
}

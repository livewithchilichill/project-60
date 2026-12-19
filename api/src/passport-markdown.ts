import { parseInlineMarkdown } from '../../shared/inline-markdown.ts';

export function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

export function renderInlineMarkdown(input: string): string {
  return parseInlineMarkdown(input).map(node => {
    const text = escapeHtml(node.text);
    if (node.kind === 'text') return text;
    if (node.kind === 'link') {
      return `<a href="${escapeHtml(node.href)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
    }
    return `<${node.kind}>${text}</${node.kind}>`;
  }).join('');
}

export function stripInlineMarkdown(input: string): string {
  return parseInlineMarkdown(input).map(node => node.text).join('').trim();
}

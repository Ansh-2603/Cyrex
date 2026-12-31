import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';

interface CodeBlockProps {
  language: string;
  code: string;
}

const KEYWORDS = new Set([
  'const',
  'let',
  'var',
  'function',
  'return',
  'if',
  'else',
  'for',
  'while',
  'import',
  'from',
  'export',
  'default',
  'async',
  'await',
  'try',
  'catch',
  'throw',
  'new',
  'class',
  'interface',
  'type',
  'true',
  'false',
  'null',
  'undefined',
  'def',
  'class',
  'SELECT',
  'FROM',
  'WHERE',
  'INSERT',
  'UPDATE',
  'DELETE',
  'ORDER',
  'BY',
  'AND',
  'OR',
  'add_header',
  'server',
  'location',
  'proxy_set_header',
  'sudo',
  'curl',
  'nmap',
  'dig',
  'openssl',
  'grep',
  'echo',
]);

// Safe pure-JSX token highlighter (never uses dangerouslySetInnerHTML)
function highlightLine(line: string, lineKey: string): React.ReactNode {
  const trimmed = line.trimStart();
  if (
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('-- ') ||
    trimmed.startsWith('/*')
  ) {
    return <span className="text-slate-500 italic">{line}</span>;
  }

  const tokenRegex =
    /("[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|`[^`\\]*(?:\\.[^`\\]*)*`|\b\d+(?:\.\d+)?\b|--?[a-zA-Z0-9-]+|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let partIdx = 0;

  while ((match = tokenRegex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(line.slice(lastIndex, match.index));
    }
    const token = match[0];
    let cls = 'text-slate-200';
    if (token.startsWith('"') || token.startsWith("'") || token.startsWith('`')) {
      cls = 'text-emerald-300';
    } else if (/^\d+(\.\d+)?$/.test(token)) {
      cls = 'text-amber-300';
    } else if (token.startsWith('-') && token.length > 1) {
      cls = 'text-sky-300';
    } else if (KEYWORDS.has(token) || KEYWORDS.has(token.toUpperCase())) {
      cls = 'text-violet-300 font-medium';
    } else if (/^CVE-\d{4}-\d{4,}$/i.test(token) || /^CWE-\d+$/i.test(token)) {
      cls = 'text-red-300 font-medium';
    }

    nodes.push(
      <span key={`${lineKey}-${partIdx}`} className={cls}>
        {token}
      </span>,
    );
    partIdx += 1;
    lastIndex = match.index + token.length;
  }

  if (lastIndex < line.length) {
    nodes.push(line.slice(lastIndex));
  }

  return nodes.length > 0 ? nodes : ' ';
}

const CodeBlock: React.FC<CodeBlockProps> = ({ language, code }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard blocked in restricted context
    }
  };

  const lines = code.replace(/\n$/, '').split('\n');

  return (
    <div className="my-2.5 rounded-md border border-slate-700/80 bg-[#070b12] overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 bg-[#0f1623] border-b border-slate-800/90">
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
          {language || 'code'}
        </span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex items-center gap-1 text-[10px] font-medium text-slate-300 hover:text-emerald-400 transition-colors cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" />
              <span className="text-emerald-400">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="p-3 overflow-x-auto text-[11px] font-mono leading-relaxed">
        <code>
          {lines.map((line, i) => (
            <div key={i}>{highlightLine(line, String(i))}</div>
          ))}
        </code>
      </pre>
    </div>
  );
};

function renderInline(text: string, keyPrefix: string): React.ReactNode[] {
  const regex = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g;
  const parts: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const key = `${keyPrefix}-${idx}`;
    idx += 1;

    if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code
          key={key}
          className="font-mono text-[11px] bg-slate-800/80 text-emerald-300 px-1.5 py-0.5 rounded"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={key} className="font-semibold text-slate-50">
          {token.slice(2, -2)}
        </strong>,
      );
    } else if (token.startsWith('*') && token.endsWith('*')) {
      parts.push(
        <em key={key} className="italic text-slate-300">
          {token.slice(1, -1)}
        </em>,
      );
    } else if (token.startsWith('[')) {
      const m = token.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/);
      if (m) {
        parts.push(
          <a
            key={key}
            href={m[2]}
            target="_blank"
            rel="noopener noreferrer"
            className="text-emerald-400 underline underline-offset-2 hover:text-emerald-300"
          >
            {m[1]}
          </a>,
        );
      } else {
        parts.push(token);
      }
    }

    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }

  return parts;
}

function renderTextSegment(segment: string, baseKey: string): React.ReactNode[] {
  const lines = segment.split('\n');
  const elements: React.ReactNode[] = [];
  let listItems: string[] = [];
  let listType: 'ul' | 'ol' | null = null;

  const flushList = (keySuffix: number) => {
    if (!listType || listItems.length === 0) return;
    if (listType === 'ul') {
      elements.push(
        <ul key={`${baseKey}-ul-${keySuffix}`} className="list-disc pl-4 space-y-1 my-1.5">
          {listItems.map((item, i) => (
            <li key={i} className="text-xs text-slate-200 leading-relaxed">
              {renderInline(item, `${baseKey}-uli-${keySuffix}-${i}`)}
            </li>
          ))}
        </ul>,
      );
    } else {
      elements.push(
        <ol key={`${baseKey}-ol-${keySuffix}`} className="list-decimal pl-4 space-y-1 my-1.5">
          {listItems.map((item, i) => (
            <li key={i} className="text-xs text-slate-200 leading-relaxed">
              {renderInline(item, `${baseKey}-oli-${keySuffix}-${i}`)}
            </li>
          ))}
        </ol>,
      );
    }
    listItems = [];
    listType = null;
  };

  lines.forEach((rawLine, i) => {
    const line = rawLine.trimEnd();
    const trimmed = line.trim();

    if (!trimmed) {
      flushList(i);
      return;
    }

    if (/^---+$/.test(trimmed)) {
      flushList(i);
      elements.push(<hr key={`${baseKey}-hr-${i}`} className="border-slate-800 my-2.5" />);
      return;
    }

    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      flushList(i);
      const level = headingMatch[1].length;
      const cls =
        level === 1
          ? 'text-sm font-bold text-slate-50 mt-3 mb-1'
          : level === 2
            ? 'text-[13px] font-semibold text-emerald-300 mt-3 mb-1'
            : 'text-xs font-semibold text-slate-100 mt-2.5 mb-1';
      elements.push(
        <h4 key={`${baseKey}-h-${i}`} className={cls}>
          {renderInline(headingMatch[2], `${baseKey}-ht-${i}`)}
        </h4>,
      );
      return;
    }

    const bulletMatch = trimmed.match(/^[-*]\s+(.+)$/);
    if (bulletMatch) {
      if (listType && listType !== 'ul') flushList(i);
      listType = 'ul';
      listItems.push(bulletMatch[1]);
      return;
    }

    const orderedMatch = trimmed.match(/^\d+\.\s+(.+)$/);
    if (orderedMatch) {
      if (listType && listType !== 'ol') flushList(i);
      listType = 'ol';
      listItems.push(orderedMatch[1]);
      return;
    }

    flushList(i);
    elements.push(
      <p key={`${baseKey}-p-${i}`} className="text-xs text-slate-200 leading-relaxed my-1.5">
        {renderInline(trimmed, `${baseKey}-pt-${i}`)}
      </p>,
    );
  });

  flushList(lines.length);
  return elements;
}

export const MarkdownRenderer: React.FC<{ content: string }> = ({ content }) => {
  const blocks: Array<{ type: 'text' | 'code'; content: string; language?: string }> = [];
  const fenceRegex = /```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = fenceRegex.exec(content)) !== null) {
    if (match.index > lastIndex) {
      blocks.push({ type: 'text', content: content.slice(lastIndex, match.index) });
    }
    blocks.push({
      type: 'code',
      language: match[1] || 'text',
      content: match[2],
    });
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < content.length) {
    blocks.push({ type: 'text', content: content.slice(lastIndex) });
  }

  return (
    <div className="space-y-0.5 break-words">
      {blocks.map((block, idx) =>
        block.type === 'code' ? (
          <CodeBlock key={idx} language={block.language || 'text'} code={block.content} />
        ) : (
          <React.Fragment key={idx}>{renderTextSegment(block.content, `seg-${idx}`)}</React.Fragment>
        ),
      )}
    </div>
  );
};

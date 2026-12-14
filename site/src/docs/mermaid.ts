import type {MermaidConfig} from 'mermaid';
import {createMermaidRenderer, type MermaidRenderer} from 'mermaid-isomorphic';

const font = 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';

const config: MermaidConfig = {
  theme: 'base',
  fontFamily: font,
  htmlLabels: false,
  themeVariables: {
    darkMode: true,
    background: '#0c0c0e',
    fontFamily: font,
    fontSize: '14px',
    primaryColor: '#1a1a1d',
    primaryTextColor: '#e8e8eb',
    primaryBorderColor: '#3c3c3f',
    secondaryColor: '#111113',
    tertiaryColor: '#111113',
    lineColor: '#7b7b7e',
    textColor: '#95959f',
    edgeLabelBackground: '#0c0c0e',
  },
  flowchart: {curve: 'basis', padding: 14, nodeSpacing: 34, rankSpacing: 42},
};

let renderer: MermaidRenderer | undefined;

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export async function renderDiagrams(sources: string[], prefix: string): Promise<string[]> {
  renderer ??= createMermaidRenderer({launchOptions: {channel: 'chrome'}});
  const results = await renderer(sources, {mermaidConfig: config, prefix});
  return results.map((result, index) => {
    if (result.status === 'rejected') throw new Error(`${prefix}: diagram ${index + 1} did not render: ${reason(result.reason)}`);
    return result.value.svg;
  });
}

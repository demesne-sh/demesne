export interface SidebarGroup {
  label: string;
  pages: string[];
}

export const sidebar: SidebarGroup[] = [
  {label: 'Start here', pages: ['index', 'workflow', 'cli']},
  {label: 'The spec language', pages: ['spec-language', 'require', 'claims', 'row-values', 'transient-subjects', 'wildcard', 'array-permissions', 'role-views']},
  {label: 'Rules stored as data', pages: ['rules-as-data', 'via-conditions', 'chains']},
  {label: 'Role stores', pages: ['role-stores']},
  {label: 'Rows and containers', pages: ['clock', 'markers', 'exclusions', 'probes', 'projections', 'checks', 'track-owner', 'changelog']},
  {label: 'Shaping reach', pages: ['reach', 'trees', 'borrowing']},
  {label: 'Your application', pages: ['runtime', 'typed-framework']},
  {label: 'Organising a spec', pages: ['multiple-files', 'what-it-is-not']},
];

export function entryId(page: string): string {
  return page === 'index' ? 'docs' : `docs/${page}`;
}

export function pagePath(page: string): string {
  return page === 'index' ? '/docs/' : `/docs/${page}/`;
}

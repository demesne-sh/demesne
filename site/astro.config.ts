import {defineConfig} from 'astro/config';
import {unified} from '@astrojs/markdown-remark';
import starlight from '@astrojs/starlight';
import grammar from '../editors/vscode/syntaxes/demesne.tmLanguage.json' with {type: 'json'};
import {project} from './src/docs/llms.ts';
import {remarkDocs} from './src/docs/remark-docs.ts';
import {entryId, sidebar} from './src/docs/sidebar.ts';
import {repositoryUrl} from './src/site.ts';

export default defineConfig({
  site: process.env['SITE_URL'] ?? 'https://demesne.sh',
  trailingSlash: 'always',
  markdown: {processor: unified({remarkPlugins: [remarkDocs]})},
  integrations: [
    starlight({
      title: 'Demesne',
      description: project.description,
      favicon: '/favicon.svg',
      editLink: {baseUrl: `${repositoryUrl}/edit/main/site/`},
      customCss: ['./src/styles/tokens.css', './src/styles/components.css', './src/styles/docs.css'],
      components: {
        Header: './src/components/docs/Header.astro',
        Footer: './src/components/docs/Footer.astro',
        SocialIcons: './src/components/docs/SocialIcons.astro',
        ThemeProvider: './src/components/docs/ThemeProvider.astro',
        ThemeSelect: './src/components/docs/ThemeSelect.astro',
      },
      expressiveCode: {
        themes: ['github-dark-default'],
        shiki: {langs: [{...grammar, name: 'demesne'}]},
        styleOverrides: {
          borderRadius: '6px',
          borderColor: 'var(--line)',
          codeBackground: 'var(--panel)',
          codeFontFamily: 'var(--mono)',
          uiFontFamily: 'var(--font)',
          frames: {
            editorBackground: 'var(--panel)',
            editorTabBarBackground: 'var(--raised)',
            editorActiveTabBackground: 'var(--panel)',
            terminalBackground: 'var(--panel)',
            terminalTitlebarBackground: 'var(--raised)',
            frameBoxShadowCssValue: 'none',
          },
        },
      },
      sidebar: sidebar.map(group => ({label: group.label, items: group.pages.map(entryId)})),
    }),
  ],
});

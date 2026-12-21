import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

const config: Config = {
  title: 'calibox-core',
  tagline: '面向 Linux 与 Android 的高性能 Rust 原生代理内核与 ADTP 传输协议',
  favicon: 'img/logo.svg',

  url: 'https://jadrens.github.io',
  baseUrl: '/calibox-core/',

  organizationName: 'jadrens',
  projectName: 'calibox-core',

  onBrokenLinks: 'throw',

  markdown: {
    format: 'md',
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: 'warn',
    },
  },

  themes: ['@docusaurus/theme-mermaid'],

  i18n: {
    defaultLocale: 'zh-Hans',
    locales: ['zh-Hans'],
  },

  presets: [
    [
      'classic',
      {
        docs: {
          sidebarPath: './sidebars.ts',
          routeBasePath: 'docs',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      defaultMode: 'dark',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'calibox-core',
      logo: {
        alt: 'calibox-core Logo',
        src: 'img/logo.svg',
      },
      items: [
        {
          type: 'docSidebar',
          sidebarId: 'docsSidebar',
          position: 'left',
          label: '文档',
        },
        {
          to: '/docs/getting-started/configuration',
          label: '配置指南',
          position: 'left',
        },
        {
          to: '/docs/protocols/adtp',
          label: 'ADTP 协议',
          position: 'left',
        },
        {
          to: '/docs/modules/dns',
          label: '模块架构',
          position: 'left',
        },
        {
          href: 'https://github.com/jadrens/calibox-core',
          label: 'GitHub',
          position: 'right',
        },
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {
          title: '文档',
          items: [
            {label: '快速开始', to: '/docs/intro'},
            {label: '配置指南', to: '/docs/getting-started/configuration'},
            {label: '模块契约', to: '/docs/architecture/contracts'},
          ],
        },
        {
          title: '传输与协议',
          items: [
            {label: 'ADTP 协议规范', to: '/docs/protocols/adtp'},
            {label: 'DirTLS / REALITY', to: '/docs/protocols/dirtls-reality'},
            {label: 'Hysteria 2', to: '/docs/protocols/hysteria2'},
            {label: 'Shadowsocks / SS2022', to: '/docs/protocols/shadowsocks'},
          ],
        },
        {
          title: '更多',
          items: [
            {
              label: 'GitHub 仓库',
              href: 'https://github.com/jadrens/calibox-core',
            },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} calibox-core · Built with React & Docusaurus`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['rust', 'toml', 'yaml', 'bash', 'json'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;

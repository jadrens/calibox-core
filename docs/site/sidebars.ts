import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
  docsSidebar: [
    'intro',
    {
      type: 'category',
      label: '快速上手',
      items: ['getting-started/configuration'],
    },
    {
      type: 'category',
      label: '传输与协议',
      items: [
        'protocols/adtp',
        'protocols/adtp-optimizer',
        'protocols/dirtls-reality',
        'protocols/hysteria2',
        'protocols/shadowsocks',
      ],
    },
    {
      type: 'category',
      label: '核心模块',
      items: [
        'modules/dns',
        'modules/route-sniffer',
        'modules/tun-linux-proxy',
        'modules/webapi',
      ],
    },
    {
      type: 'category',
      label: '架构与契约',
      items: ['architecture/contracts'],
    },
  ],
};

export default sidebars;

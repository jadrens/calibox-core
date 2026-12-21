import type {ReactNode} from 'react';
import Link from '@docusaurus/Link';
import Heading from '@theme/Heading';
import styles from './styles.module.css';

type FeatureItem = {
  title: string;
  description: string;
  to: string;
  badge: string;
};

const FeatureList: FeatureItem[] = [
  {
    badge: 'Transport',
    title: 'ADTP 自适应传输协议',
    description:
      '支持标准 UDP、内置 eBPF TCX/XDP Fake-TCP（adtp-ftcp-mimic）以及点对点 TUN Fake-TCP（adtp-ftcp-tun），结合 FEC 与 ARQ 双模式自适应恢复。',
    to: '/docs/protocols/adtp',
  },
  {
    badge: 'Protocols',
    title: '多协议原生 Rust 实现',
    description:
      '进程内集成 VLESS + DirTLS / REALITY / Vision / PQ 加密、Hysteria 2（含 Brutal 与端口跳跃）、Shadowsocks / SS2022 及轻量低 CPU 密码套件。',
    to: '/docs/protocols/dirtls-reality',
  },
  {
    badge: 'Networking',
    title: 'Linux / Android TUN 与自动路由',
    description:
      '基于纯内核 Netlink 自动管理策略路由表、nf_tables 重定向、systemd-resolved D-Bus DNS 接管与 Android VpnService 原生桥接。',
    to: '/docs/modules/tun-linux-proxy',
  },
  {
    badge: 'Control',
    title: '规则路由、DNS 与 WebAPI',
    description:
      '内置 DoT / DoH / DoQ / UDP / TCP DNS 解析器、TLS/HTTP/QUIC 嗅探、LuaJIT 可编程路由脚本以及兼容控制器的实时监控 API。',
    to: '/docs/modules/dns',
  },
];

function Feature({badge, title, description, to}: FeatureItem) {
  return (
    <div className="col col--6 margin-bottom--lg">
      <Link className={styles.card} to={to}>
        <span className={styles.badge}>{badge}</span>
        <Heading as="h3" className={styles.cardTitle}>
          {title}
        </Heading>
        <p className={styles.cardDesc}>{description}</p>
      </Link>
    </div>
  );
}

export default function HomepageFeatures(): ReactNode {
  return (
    <section className={styles.features}>
      <div className="container">
        <div className="row">
          {FeatureList.map((props, idx) => (
            <Feature key={idx} {...props} />
          ))}
        </div>
      </div>
    </section>
  );
}

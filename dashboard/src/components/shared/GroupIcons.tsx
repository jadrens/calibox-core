import AR from 'flag-svg/AR.svg?no-inline';
import AU from 'flag-svg/AU.svg?no-inline';
import BR from 'flag-svg/BR.svg?no-inline';
import CA from 'flag-svg/CA.svg?no-inline';
import CN from 'flag-svg/CN.svg?no-inline';
import DE from 'flag-svg/DE.svg?no-inline';
import EU from 'flag-svg/EU.svg?no-inline';
import FR from 'flag-svg/FR.svg?no-inline';
import GB from 'flag-svg/GB.svg?no-inline';
import HK from 'flag-svg/HK.svg?no-inline';
import ID from 'flag-svg/ID.svg?no-inline';
import IN from 'flag-svg/IN.svg?no-inline';
import JP from 'flag-svg/JP.svg?no-inline';
import KR from 'flag-svg/KR.svg?no-inline';
import MO from 'flag-svg/MO.svg?no-inline';
import MY from 'flag-svg/MY.svg?no-inline';
import NL from 'flag-svg/NL.svg?no-inline';
import PH from 'flag-svg/PH.svg?no-inline';
import RU from 'flag-svg/RU.svg?no-inline';
import SG from 'flag-svg/SG.svg?no-inline';
import TH from 'flag-svg/TH.svg?no-inline';
import TR from 'flag-svg/TR.svg?no-inline';
import TW from 'flag-svg/TW.svg?no-inline';
import US from 'flag-svg/US.svg?no-inline';
import VN from 'flag-svg/VN.svg?no-inline';
import * as React from 'react';
import { LuWaypoints } from 'react-icons/lu';

import { tint, type GroupIconComponent } from './iconTint';

// country-flag-icons 的 3:2 国旗以独立 SVG 文件引用（?no-inline），不进 JS 包，用到哪面才下载哪面；
// 宽占满图标位，高按比例缩
function flag(src: string): GroupIconComponent {
  return function FlagIcon({ size }) {
    return (
      <img
        src={src}
        alt=""
        width={size}
        height={(size * 2) / 3}
        decoding="async"
        // 白底的旗（日本、韩国）在浅色卡片上要一圈细边才看得出轮廓
        style={{ borderRadius: 2, display: 'block', boxShadow: '0 0 0 1px var(--color-separator)' }}
      />
    );
  };
}

// 按地区命名的组：ISO 代码、三字母代码、英文名、中文名。容易和普通单词撞的代码（in、id、my、th…）只认全名
const REGIONS: [string, string][] = [
  ['cn|chn|china|中国|大陆|回国', CN],
  ['hk|hkg|hong ?kong|香港', HK],
  ['tw|twn|taiwan|台湾|臺灣', TW],
  ['mo|macau|macao|澳门|澳門', MO],
  ['jp|jpn|japan|日本', JP],
  ['kr|kor|korea|south korea|韩国|韓國', KR],
  ['sg|sgp|singapore|新加坡|狮城|獅城', SG],
  ['us|usa|united states|america|美国|美國', US],
  ['ca|can|canada|加拿大', CA],
  ['uk|gb|gbr|united kingdom|britain|英国|英國', GB],
  ['eu|europe|欧洲|歐洲|欧盟', EU],
  ['de|deu|germany|德国|德國', DE],
  ['fr|fra|france|法国|法國', FR],
  ['nl|nld|netherlands|荷兰|荷蘭', NL],
  ['ru|rus|russia|俄罗斯|俄羅斯', RU],
  ['tr|tur|turkey|türkiye|土耳其', TR],
  ['au|aus|australia|澳大利亚|澳洲', AU],
  ['india|印度', IN],
  ['indonesia|印尼|印度尼西亚', ID],
  ['malaysia|马来西亚|馬來西亞', MY],
  ['thailand|泰国|泰國', TH],
  ['vn|vnm|vietnam|越南', VN],
  ['philippines|菲律宾|菲律賓', PH],
  ['br|bra|brazil|巴西', BR],
  ['argentina|阿根廷', AR],
];

// 后面不能再跟字母：us 不会命中 user，de 不会命中 default；SG01、jp-01、香港 IPLC 都算
const REGION_ICONS = REGIONS.map(([names, src]): [RegExp, GroupIconComponent] => [
  new RegExp(`^(?:${names})(?![a-z])`, 'i'),
  flag(src),
]);

// 节点名里的地区常在中间：IPLC-HK-01、trans_hy2_jp。只认整段，hkgp1 这种连写的不猜
const NAME_SEPARATORS = /[\s_\-|·,.()[\]]+/;
const regionCache = new Map<string, GroupIconComponent | undefined>();

export function getRegionIcon(name: string): GroupIconComponent | undefined {
  if (regionCache.has(name)) return regionCache.get(name);
  let icon: GroupIconComponent | undefined;
  for (const part of [name, ...name.split(NAME_SEPARATORS)]) {
    if (!part) continue;
    icon = REGION_ICONS.find(([re]) => re.test(part))?.[1];
    if (icon) break;
  }
  regionCache.set(name, icon);
  return icon;
}

type IconTable = [RegExp, GroupIconComponent][];

// 品牌表在首屏后台加载；加载前只认地区，GroupIcon 订阅加载完成后重渲
let brandTable: IconTable | null = null;
const listeners = new Set<() => void>();
const groupCache = new Map<string, GroupIconComponent | undefined>();
void import('./GroupIconTable').then((m) => {
  brandTable = [...m.BRAND_ICONS, [/^proxy-china\b/i, flag(CN)], ...REGION_ICONS];
  groupCache.clear();
  listeners.forEach((l) => l());
});
function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}
const isTableLoaded = () => brandTable !== null;

/** 组名开头命中就在名称前加图标，不分大小写；按顺序取第一个命中的 */
export function getGroupIcon(name: string): GroupIconComponent | undefined {
  if (!brandTable) return getRegionIcon(name);
  // 节点卡片一屏可能上千张，结果按名字缓存，不用每次把整张正则表跑一遍
  if (groupCache.has(name)) return groupCache.get(name);
  const icon = brandTable.find(([re]) => re.test(name))?.[1];
  groupCache.set(name, icon);
  return icon;
}

// 组名自己以 emoji / 国旗开头时已经有“图标”了，不再补
export function hasLeadingEmoji(name: string): boolean {
  return /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator})/u.test(name);
}

const DefaultGroupIcon = tint(LuWaypoints, 'var(--color-text-secondary)');

/**
 * 代理组标题前的图标：配置里 proxy-groups[].icon 给的图片优先（加载失败回退），
 * 其次按组名匹配，都没有就用通用图标
 */
export function GroupIcon({ name, src, size }: { name: string; src?: string; size: number }) {
  const [broken, setBroken] = React.useState(false);
  const loaded = React.useSyncExternalStore(subscribe, isTableLoaded);
  if (src && !broken) {
    return (
      <img
        src={src}
        width={size}
        height={size}
        alt=""
        loading="lazy"
        decoding="async"
        referrerPolicy="no-referrer"
        onError={() => setBroken(true)}
        style={{ display: 'block', objectFit: 'contain' }}
      />
    );
  }
  const Icon = getGroupIcon(name) ?? (loaded ? DefaultGroupIcon : null);
  // 表还没到时先占位，免得通用图标闪一下再换成品牌图标
  return Icon ? <Icon size={size} /> : <span style={{ width: size, height: size }} />;
}

/**
 * GeoSite 规则命中的站点集合，比如 google、category-ads-all、openai@cn，
 * 去掉 category- 前缀和 @属性后套用组图标的同一张表。
 */
export function getGeositeIcon(payload: string): GroupIconComponent | undefined {
  if (!payload) return undefined;
  return getGroupIcon(payload.replace(/^category-/i, '').replace(/@.*$/, ''));
}

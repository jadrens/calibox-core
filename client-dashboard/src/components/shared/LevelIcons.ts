import type { IconType } from 'react-icons';
import {
  MdArrowForward,
  MdBugReport,
  MdCode,
  MdErrorOutline,
  MdInfoOutline,
  MdPublic,
  MdRule,
  MdVolumeOff,
  MdWarningAmber,
} from 'react-icons/md';

/** 日志级别 → 图标，键是 mihomo 的 log-level / 日志 type */
export const LOG_LEVEL_ICONS: Record<string, IconType> = {
  debug: MdBugReport,
  info: MdInfoOutline,
  warning: MdWarningAmber,
  error: MdErrorOutline,
  silent: MdVolumeOff,
};

/** 代理模式 → 图标，键是小写的 mode */
export const MODE_ICONS: Record<string, IconType> = {
  direct: MdArrowForward,
  rule: MdRule,
  script: MdCode,
  global: MdPublic,
};

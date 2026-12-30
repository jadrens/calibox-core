import type { IconType } from 'react-icons';
import {
  MdBrightnessAuto,
  MdDarkMode,
  MdOutlineDarkMode,
  MdOutlineLightMode,
} from 'react-icons/md';

export const THEME_ICONS: Record<string, IconType> = {
  auto: MdBrightnessAuto,
  light: MdOutlineLightMode,
  dark: MdOutlineDarkMode,
  black: MdDarkMode,
};

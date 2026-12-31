import * as React from 'react';

type Props = {
  width?: number;
  height?: number;
  className?: string;
};

/** Clean geometric cube / box mark for Calibox Dashboard */
export default function SvgCalibox({ width = 40, height = 40, className }: Props) {
  return (
    <svg
      width={width}
      height={height}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="4"
        y="4"
        width="56"
        height="56"
        rx="16"
        fill="var(--md-sys-color-primary-container)"
      />
      <path
        d="M32 14L48 23.2V40.8L32 50L16 40.8V23.2L32 14Z"
        stroke="var(--md-sys-color-on-primary-container)"
        strokeWidth="3.2"
        strokeLinejoin="round"
      />
      <path
        d="M32 32V50M32 32L48 23.2M32 32L16 23.2"
        stroke="var(--md-sys-color-on-primary-container)"
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="32" r="3.5" fill="var(--md-sys-color-primary)" />
    </svg>
  );
}

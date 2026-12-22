import type { IconType } from 'react-icons';

export type GroupIconComponent = (props: { size: number }) => React.ReactElement;

export function tint(Icon: IconType, color: string): GroupIconComponent {
  return function TintedIcon({ size }) {
    return <Icon size={size} color={color} />;
  };
}

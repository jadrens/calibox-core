import * as RadixTooltip from '@radix-ui/react-tooltip';
import * as React from 'react';

// 对外保持与原 @reach/tooltip 相近的 `label` API，封装 Radix Tooltip。
// 全局的 RadixTooltip.Provider 在 app/providers.tsx 中提供。
export function Tooltip({
  label,
  children,
  disabled,
  'aria-label': ariaLabel,
}: {
  label: React.ReactNode;
  children: React.ReactElement;
  disabled?: boolean;
  'aria-label'?: string;
}) {
  const [open, setOpen] = React.useState(false);

  React.useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  const handleOpenChange = React.useCallback(
    (next: boolean) => {
      if (disabled) {
        setOpen(false);
        return;
      }
      setOpen(next);
    },
    [disabled],
  );

  return (
    <RadixTooltip.Root open={disabled ? false : open} onOpenChange={handleOpenChange}>
      <RadixTooltip.Trigger asChild>{children}</RadixTooltip.Trigger>
      <RadixTooltip.Portal>
        <RadixTooltip.Content className="tooltip-content" sideOffset={5} aria-label={ariaLabel}>
          {label}
        </RadixTooltip.Content>
      </RadixTooltip.Portal>
    </RadixTooltip.Root>
  );
}

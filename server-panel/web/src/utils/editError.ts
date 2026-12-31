import { Messages } from '~/i18n/messages';
import { LastInboundUserError } from '~/yaml/document';

export function describeEditError(err: unknown, t: Messages): string {
  if (err instanceof LastInboundUserError) {
    return t.users.errLastInboundUser.replace('{inbound}', err.inboundName);
  }
  return err instanceof Error ? err.message : String(err);
}

import {
  initialState as app,
  removeClashAPIConfig,
  selectClashAPIConfig,
  updateAppConfig,
  updateCollapsibleIsOpen,
  updateCollapsibleIsOpenBulk,
} from './app';
import { initialState as configs } from './configs';
import { initialState as modals } from './modals';

export const initialState = {
  app: app(),
  modals,
  configs,
};

export const actions = {
  updateAppConfig,

  app: {
    updateCollapsibleIsOpen,
    updateCollapsibleIsOpenBulk,
    updateAppConfig,
    removeClashAPIConfig,
    selectClashAPIConfig,
  },
};

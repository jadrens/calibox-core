import Config from '~/components/config/Config';
import { getAccent, getClashAPIConfig, getLang, getTheme } from '~/store/app';
import { getConfigs } from '~/store/configs';
import { connect } from '~/store/StateProvider';
import { State } from '~/store/types';

const mapState = (state: State) => ({
  configs: getConfigs(state),
  apiConfig: getClashAPIConfig(state),
  theme: getTheme(state),
  accent: getAccent(state),
  lang: getLang(state),
});

export default connect(mapState)(Config);

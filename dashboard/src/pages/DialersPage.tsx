import Dialers from '~/components/dialers/Dialers';
import { getClashAPIConfig } from '~/store/app';
import { connect } from '~/store/StateProvider';
import { State } from '~/store/types';

const mapState = (state: State) => ({
  apiConfig: getClashAPIConfig(state),
});

export default connect(mapState)(Dialers);

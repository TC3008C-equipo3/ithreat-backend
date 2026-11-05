const { fetchNVD } = require('./connectors/nvdConnector');
const { saveRawData } = require('./utils/saveRawData');

fetchNVD({ hoursBack: 168 }).then((d) => saveRawData('nvd', d));
import { refreshUpdateState, updateStatePath } from '../runtime/update-check.js';

const path = updateStatePath();
if (path !== undefined) await refreshUpdateState(path);

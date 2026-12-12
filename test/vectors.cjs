// Shared test vectors against the CommonJS build.   node test/vectors.cjs
'use strict';
const sdk = require('../dist/index.cjs');

import('./run-vectors.mjs').then((m) => m.runVectors(sdk, 'CJS dist/index.cjs'));

// Shared test vectors against the ES module build.   node test/vectors.mjs
import { runVectors } from './run-vectors.mjs';
import * as sdk from '../src/index.mjs';

await runVectors(sdk, 'ESM src/index.mjs');

// Serves the deliberately leaky sample app from the test suite on
// localhost:5173, with a mock Supabase/Firebase/Gemini backend on :54321.
// Everything is local and every key is fake. Used by demo/gif.py and for
// trying the tool safely:  node demo/sample-app.js
import { startSampleApp, startBackend } from '../test/helpers/sample-app.js';
import { makeFakes } from '../test/helpers/fakes.js';
import { tokenFor, expectedValue } from '../src/verify.js';

const seed = 7;
let app;
const be = await startBackend({ fakes: makeFakes(seed), siteOrigin: () => app.url, port: 54321 });
app = await startSampleApp({ backend: be, seed, port: 5173 });
if (process.argv.includes('--verified')) app.setFile('/.well-known/peekleak-verify.txt', expectedValue(tokenFor(app.url)));
process.stdout.write(`sample app: ${app.url}\nmock backend: ${be.base}\nPEEKLEAK_ENDPOINTS='${JSON.stringify(be.endpoints)}'\n`);

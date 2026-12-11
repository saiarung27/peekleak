// Serves the deliberately leaky sample app from the test suite on
// localhost:5173, with a mock Supabase/Firebase/Gemini backend on :54321.
// Everything is local and every key is fake. Used by demo/gif.py and for
// trying the tool safely:  node demo/sample-app.js
import { startSampleApp, startBackend } from '../test/helpers/sample-app.js';
import { makeFakes } from '../test/helpers/fakes.js';
import { tokenFor, expectedValue } from '../src/verify.js';

const seed = 7;
let app;
// The Gemini key is restricted to the address the site is served at; the demo uses localhost.
const be = await startBackend({ fakes: makeFakes(seed), siteOrigin: () => process.env.DEMO_ORIGIN || "http://localhost:5173", port: 54321 });
app = await startSampleApp({ backend: be, seed, port: 5173 });
// --verified publishes the ownership file, as the site's owner would (for both
// names of this address, since the token is per origin).
if (process.argv.includes('--verified')) {
  const lines = [app.url, 'http://localhost:5173'].map((o) => expectedValue(tokenFor(o)));
  app.setFile('/.well-known/peekleak-verify.txt', lines.join('\n') + '\n');
}
process.stdout.write(`sample app: ${app.url}\nmock backend: ${be.base}\nPEEKLEAK_ENDPOINTS='${JSON.stringify(be.endpoints)}'\n`);

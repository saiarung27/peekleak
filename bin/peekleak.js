#!/usr/bin/env node
// Checked before anything else loads, so an old Node gets a clear message
// instead of a syntax error from newer code.
const [major] = process.versions.node.split('.').map(Number);
if (major < 22) {
  process.stderr.write(`peekleak needs Node.js 22 or newer (this is ${process.version}).\n`);
  process.exit(2);
}
const { main } = await import('../src/cli.js');
process.exitCode = await main(process.argv.slice(2));

// The tool's name lives here so a rename touches one place in code.
import { readFileSync } from 'node:fs';

export const NAME = 'peekleak';
// One source of truth for the version: package.json (always in the npm package).
export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
export const VERIFY_FILE = `/.well-known/${NAME}-verify.txt`;
export const VERIFY_DNS_PREFIX = `_${NAME}`;
export const USER_AGENT = `${NAME}/${VERSION} (read-only security self-check; +https://github.com/saiarung27/${NAME})`;

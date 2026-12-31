// Thin Playwright adapter (ESM wrapper over playwright.cjs).
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const mod = require('./playwright.cjs');
export const launchManagedPlaywright = mod.launchManagedPlaywright;
export const withManagedPlaywright = mod.withManagedPlaywright;

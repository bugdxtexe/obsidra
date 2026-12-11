// Resolve hook for node --test: the app sources use bundler-style extensionless
// relative imports (e.g. "./data"), which node ESM rejects. This hook retries
// those specifiers with a ".ts" suffix so tests can import the real modules.
// Registered from mock-contract.test.mjs; not used by the app build.
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

export async function resolve(specifier, context, next) {
  if ((specifier.startsWith("./") || specifier.startsWith("../")) && !/\.(ts|js|mjs|json)$/.test(specifier)) {
    const withTs = new URL(`${specifier}.ts`, context.parentURL);
    if (existsSync(fileURLToPath(withTs))) return next(withTs.href, context);
  }
  return next(specifier, context);
}

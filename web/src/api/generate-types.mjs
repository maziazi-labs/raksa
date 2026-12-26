// Generates web/src/api/schema.ts from web/src/api/openapi.json.
//
//   npm --prefix web run api:types         # rewrite schema.ts
//   npm --prefix web run api:types:check   # fail when schema.ts is stale
//
// `api:types:check` runs before `tsc` in `npm run typecheck`, so CI fails when
// the committed types no longer match the OpenAPI schema.

import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { generateApi } from "swagger-typescript-api";

const here = dirname(fileURLToPath(import.meta.url));
const schemaPath = join(here, "openapi.json");
const outputPath = join(here, "schema.ts");
const header = "// Generated from openapi.json by `npm run api:types`. Do not edit by hand.\n\n";
const check = process.argv.includes("--check");

const { files } = await generateApi({
  input: schemaPath,
  output: false,
  generateClient: false,
  silent: true,
});

const file = files[0];
if (!file) {
  console.error("swagger-typescript-api produced no output");
  process.exit(1);
}
const generated = header + file.fileContent;

if (check) {
  let current = "";
  try {
    current = await readFile(outputPath, "utf8");
  } catch {
    current = "";
  }
  if (current !== generated) {
    console.error("web/src/api/schema.ts is stale. Run `npm --prefix web run api:types`.");
    process.exit(1);
  }
} else {
  await writeFile(outputPath, generated, "utf8");
  console.log(`wrote ${outputPath}`);
}

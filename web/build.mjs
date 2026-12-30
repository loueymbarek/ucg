// Makes the files of dist/, which are part of the server program. The same sources always give the same files:
// scripts/web-check.sh builds them again and compares.
import { build } from "esbuild";
import { copyFile, readFile, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));

// The types of the answers come from the contract, which the tests of internal/lab compare with the server.
const contract = JSON.parse(await readFile("../contracts/openapi.json", "utf8"));
const type = (s) => {
  if (s.$ref) return s.$ref.split("/").at(-1);
  if (s.enum) return s.enum.map((v) => JSON.stringify(v)).join(" | ");
  switch (s.type) {
    case "string": case "boolean": return s.type;
    case "integer": case "number": return "number";
    case "array": return `readonly (${type(s.items)})[]`;
    case "object":
      if (s.properties) return `{ ${Object.entries(s.properties).map(([k, v]) => `readonly ${JSON.stringify(k)}${s.required?.includes(k) ? "" : "?"}: ${type(v)}`).join("; ")} }`;
      return `Readonly<Record<string, ${type(s.additionalProperties)}>>`;
  }
  throw new Error("the contract has something that build.mjs does not know: " + JSON.stringify(s));
};
await writeFile("src/contract.ts", "// Made by build.mjs from contracts/openapi.json. Do not edit.\n" +
  Object.entries(contract.components.schemas).map(([name, s]) => `export type ${name} = ${type(s)};\n`).join(""));

await rm("dist", { recursive: true, force: true }); // nothing else gets into the server
await build({
  entryPoints: { app: "src/main.tsx" },
  outdir: "dist",
  bundle: true,
  minify: true,
  format: "iife",
  target: "es2022",
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"' },
  legalComments: "eof", // the licence of React stays with it
  logLevel: "warning",
});
await copyFile("src/index.html", "dist/index.html");
await copyFile("src/icon.svg", "dist/icon.svg");

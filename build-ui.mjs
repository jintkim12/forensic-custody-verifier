import { readFile, writeFile } from "node:fs/promises";

const here = name => new URL(name, import.meta.url);
const report = JSON.parse(await readFile(here("evidence/report.json"), "utf8"));
const template = await readFile(here("ui/template.html"), "utf8");
const token = "<!--VERIFIER_REPORT-->";
if (template.split(token).length !== 2) throw new Error("Expected one report placeholder.");
const payload = JSON.stringify(report).replaceAll("<", "\\u003c");
const index = template.replace(token, () => payload);
if (process.argv.includes("--check")) {
  if (await readFile(here("index.html"), "utf8") !== index) {
    throw new Error("index.html is stale. Run node build-ui.mjs.");
  }
} else {
  await writeFile(here("index.html"), index);
}

// Generates public/diagrams/{name}.{light,dark}.svg (zh) and
// public/diagrams/en/{name}.{light,dark}.svg.
//
// Every scripts/diagrams/<name>.ts (except lib.ts, build.ts and _helpers.ts)
// must `export default` a Diagram. Run: bun run diagrams [name...]
import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Canvas, type Diagram, type Locale, type Mode } from "./lib";

const SRC = join(process.cwd(), "scripts/diagrams");
const OUT = join(process.cwd(), "public/diagrams");
const only = process.argv.slice(2);
let warnings = 0;

const files = readdirSync(SRC)
  .filter((f) => f.endsWith(".ts") && !f.startsWith("_") && f !== "lib.ts" && f !== "build.ts")
  .sort();

for (const file of files) {
  const d: Diagram = (await import(join(SRC, file))).default;
  if (!d) throw new Error(`${file}: missing default export`);
  if (only.length && !only.includes(d.name)) continue;
  for (const locale of ["zh", "en"] as Locale[]) {
    for (const mode of ["light", "dark"] as Mode[]) {
      const c = new Canvas(locale, mode, d.width ?? 760);
      const height = d.draw(c);
      const dir = locale === "zh" ? OUT : join(OUT, "en");
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, `${d.name}.${mode}.svg`), c.render(height, c.t(d.label)));
      if (mode === "light") {
        for (const w of c.warnings) {
          console.warn(`  ⚠ ${d.name}: ${w}`);
          warnings++;
        }
      }
    }
  }
  console.log(`✓ ${d.name}`);
}
if (warnings) {
  console.warn(`${warnings} layout warning(s)`);
  process.exitCode = 1;
}

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const sourceDirectory = fileURLToPath(new URL(".", import.meta.url));
const projectRoot = fileURLToPath(new URL("..", import.meta.url));

test("source imports only Node built-ins and relative modules", () => {
  const files = readdirSync(sourceDirectory).filter((file) => file.endsWith(".ts"));

  for (const file of files) {
    const source = readFileSync(join(sourceDirectory, file), "utf8");
    const specifiers = [
      ...source.matchAll(/from\s+["']([^"']+)["']/g),
      ...source.matchAll(/import\s*\(\s*["']([^"']+)["']\s*\)/g),
      ...source.matchAll(/import\s+["']([^"']+)["']/g),
    ].map((match) => match[1]);

    for (const specifier of specifiers) {
      if (specifier === undefined || specifier.startsWith("node:") || specifier.startsWith(".")) {
        continue;
      }
      assert.fail(`${file} imports non-independent module "${specifier}"`);
    }
  }
});

test("package has no third-party runtime dependencies", () => {
  const packageJson = JSON.parse(readFileSync(join(projectRoot, "package.json"), "utf8")) as {
    dependencies?: Record<string, string>;
  };

  assert.deepEqual(packageJson.dependencies ?? {}, {});
});

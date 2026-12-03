import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DirectoryReplayStore } from "./directory-replay-store.ts";

function withTempDir(run: (directory: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), "xsro-replay-"));
  try {
    run(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("directory replay store claims an id exactly once", () => {
  withTempDir((directory) => {
    const store = new DirectoryReplayStore(directory);
    assert.equal(store.claim("message-id"), true);
    assert.equal(store.claim("message-id"), false);
  });
});

test("directory replay store survives a new instance", () => {
  withTempDir((directory) => {
    assert.equal(new DirectoryReplayStore(directory).claim("persisted"), true);
    assert.equal(new DirectoryReplayStore(directory).claim("persisted"), false);
  });
});

test("directory replay store hashes ids and cannot escape the directory", () => {
  withTempDir((directory) => {
    const store = new DirectoryReplayStore(directory);
    assert.equal(store.claim("../../outside"), true);

    const files = readdirSync(directory);
    assert.equal(files.length, 1);
    assert.match(files[0] ?? "", /^[a-f0-9]{64}$/);
  });
});

test("directory replay store accepts distinct ids", () => {
  withTempDir((directory) => {
    const store = new DirectoryReplayStore(directory);
    assert.equal(store.claim("first"), true);
    assert.equal(store.claim("second"), true);
    assert.equal(readdirSync(directory).length, 2);
  });
});

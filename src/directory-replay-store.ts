import { createHash } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, unlinkSync, writeSync } from "node:fs";
import { join } from "node:path";
import type { ReplayStore } from "./xsro.ts";

/**
 * Durable, process-shared replay store backed by one exclusive file per
 * message ID. `O_CREAT | O_EXCL` makes the claim atomic across processes on a
 * local filesystem, and the claim survives process restarts.
 *
 * Message IDs are hashed before use as file names, so caller-controlled input
 * cannot escape the directory.
 *
 * Limits: one file per claimed message, and pruning/retention is the caller's
 * job. `O_EXCL` atomicity is not guaranteed on every network filesystem.
 */
export class DirectoryReplayStore implements ReplayStore {
  readonly #directory: string;

  constructor(directory: string) {
    this.#directory = directory;
    mkdirSync(directory, { recursive: true });
  }

  claim(messageId: string): boolean {
    const fileName = createHash("sha256").update(messageId, "utf8").digest("hex");
    const filePath = join(this.#directory, fileName);

    let fd: number;
    try {
      fd = openSync(filePath, "wx");
    } catch (error) {
      if (isErrno(error, "EEXIST")) {
        return false;
      }
      throw error;
    }

    try {
      writeSync(fd, `${Date.now()}\n`);
      fsyncSync(fd);
      closeSync(fd);
      return true;
    } catch (error) {
      try {
        closeSync(fd);
      } catch {
        // The original error is the useful one.
      }
      try {
        unlinkSync(filePath);
      } catch {
        // Best effort: the claim did not complete, so leave no false record.
      }
      throw error;
    }
  }
}

function isErrno(error: unknown, code: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === code
  );
}

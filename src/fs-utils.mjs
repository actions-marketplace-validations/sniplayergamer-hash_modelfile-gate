// Safe filesystem discovery & bounded UTF-8 file reading (prevents symlink loops, binary reads, duplicates, and OOM).

import fs from "node:fs";
import path from "node:path";

export const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB hard ceiling
const IGNORED_DIRS = new Set([".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"]);

export function isModelfileName(fileName) {
  const base = path.basename(fileName);
  return (
    base === "Modelfile" ||
    base.startsWith("Modelfile.") ||
    base.endsWith(".modelfile") ||
    base.endsWith(".Modelfile")
  );
}

export function discoverModelfiles(targetPaths) {
  const results = [];
  const visitedDirs = new Set();
  const seenFiles = new Set();

  function addFile(filePath) {
    let realFile;
    try {
      realFile = fs.realpathSync(filePath);
    } catch {
      realFile = path.resolve(filePath);
    }
    if (!seenFiles.has(realFile)) {
      seenFiles.add(realFile);
      results.push(filePath);
    }
  }

  function walk(currentPath, explicit = false) {
    let lstat;
    try {
      lstat = fs.lstatSync(currentPath);
    } catch (err) {
      throw new Error(`Cannot access path '${currentPath}': ${err.code || err.message}`);
    }

    if (lstat.isSymbolicLink()) {
      let stat;
      try {
        stat = fs.statSync(currentPath);
      } catch (err) {
        throw new Error(`Broken symlink '${currentPath}': ${err.code || err.message}`);
      }
      if (stat.isDirectory()) return;
      if (explicit || isModelfileName(currentPath)) {
        addFile(currentPath);
      }
      return;
    }

    if (lstat.isFile()) {
      if (explicit || isModelfileName(currentPath)) {
        addFile(currentPath);
      }
      return;
    }

    if (lstat.isDirectory()) {
      let realDir;
      try {
        realDir = fs.realpathSync(currentPath);
      } catch {
        return;
      }
      if (visitedDirs.has(realDir)) return;
      visitedDirs.add(realDir);

      const entries = fs.readdirSync(currentPath, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
      for (const entry of entries) {
        if (entry.isDirectory() && IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(currentPath, entry.name), false);
      }
    }
  }

  for (const p of targetPaths) {
    walk(p, true);
  }

  return results;
}

export function readModelfileSafe(filePath) {
  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    throw new Error(`Path is not a regular file: '${filePath}'`);
  }
  if (stat.size > MAX_FILE_BYTES) {
    throw new Error(
      `File '${filePath}' (${stat.size} bytes) exceeds maximum allowed size (${MAX_FILE_BYTES} bytes).`
    );
  }
  const buf = fs.readFileSync(filePath);
  if (buf.includes(0)) {
    throw new Error(`File '${filePath}' appears to be binary (contains NUL byte).`);
  }
  return buf.toString("utf8");
}

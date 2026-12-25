#!/usr/bin/env node
import { isDirectExecution, runCli } from "../cli.js";

export { createCli, isDirectExecution, runCli, type CliIo } from "../cli.js";

if (isDirectExecution(import.meta.url, process.argv[1])) {
  const code = await runCli(process.argv.slice(2));
  process.exitCode = code;
}

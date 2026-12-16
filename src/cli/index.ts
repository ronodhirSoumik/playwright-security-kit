#!/usr/bin/env node
import { runGateCommand } from './gate.js';
import { runMergeCommand } from './merge.js';

function printUsage(): void {
  console.log(`Usage: playwright-security-kit <command> [options]

Commands:
  gate    Evaluate a report.json against severity/confidence thresholds
          Options: --report <path> --fail-on <severity|none> --min-confidence <level>
  merge   Merge multiple shard report.json files into deduplicated outputs
          Options: --output-dir <dir> --formats <json,html,sarif> <file1.json> <file2.json> ...
`);
}

const [, , subcommand, ...rest] = process.argv;

if (!subcommand || subcommand === '--help' || subcommand === '-h') {
  printUsage();
  process.exitCode = 0;
} else if (subcommand === 'gate') {
  process.exitCode = runGateCommand(rest);
} else if (subcommand === 'merge') {
  process.exitCode = runMergeCommand(rest);
} else {
  console.error(`[playwright-security-kit] Unknown command "${subcommand}".`);
  printUsage();
  process.exitCode = 1;
}

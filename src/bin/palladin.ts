#!/usr/bin/env node
import { launchNativeRuntime, NATIVE_RUNTIME_VERSION } from '../runtime/native-dispatch.js';
import { RUNTIME_SOURCE_SHA } from '../runtime/version-policy-build.js';

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === 'update') {
  const { runUpdate } = await import('../runtime/update.js');
  process.exitCode = await runUpdate();
} else if (RUNTIME_SOURCE_SHA === '') {
  process.exitCode = await launchNativeRuntime(args);
} else {
  const { withUpdateNotice } = await import('../runtime/update-check.js');
  process.exitCode = await withUpdateNotice(
    args, NATIVE_RUNTIME_VERSION, () => launchNativeRuntime(args),
  );
}

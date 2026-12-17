// CI only. The pinned restore CLI fixes password=null. Call the exported
// manager on the same offline clone rather than inventing a CLI option.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

let stage = 'clone';

async function exercise() {
  const root = path.dirname(process.cwd());
  const mode = process.argv[2];
  if (!/^\/opt\/otkrytie-v2-ci\.[A-Za-z0-9]+\/core-first-activation$/.test(root) ||
      process.cwd() !== path.join(root, 'app') || process.getuid() === 0 ||
      process.env.CI !== 'true' || process.env.STORAGE_PATH !== path.join(root, 'storage') ||
      process.env.APP_ENV_PATH !== path.join(root, 'runtime.env') ||
      !['correct', 'wrong'].includes(mode)) throw new Error('Unexpected disposable clone');
  const archive = path.join(root, 'cf02-encrypted.nbdata');
  if (fs.realpathSync(archive) !== archive || fs.realpathSync(process.env.STORAGE_PATH) !== process.env.STORAGE_PATH) {
    throw new Error('Unexpected clone paths');
  }
  stage = 'modules';
  const { Application } = require('@nocobase/server');
  const { parseDatabaseOptionsFromEnv } = require('@nocobase/database');
  const { RestoreManager } = require('@nocobase/plugin-backups/server');
  stage = 'database';
  const database = await parseDatabaseOptionsFromEnv();
  if (database.dialect !== 'postgres' || database.database !== 'otkrytie_v2_cf_plugin' ||
      database.username !== 'otkrytie_v2_ci' || database.host !== '127.0.0.1' ||
      String(database.port) !== '5432' || database.schema || database.tablePrefix) {
    throw new Error('Unexpected backing database');
  }
  stage = 'input';
  const password = fs.readFileSync(0, 'utf8');
  if (!password || password.length > 100) throw new Error('Missing synthetic password');
  stage = 'application';
  const app = new Application({ database, skipSupervisor: true });
  try {
    if (app.getPackageVersion() !== '2.2.53') throw new Error('Unexpected platform version');
    stage = 'manager';
    const manager = new RestoreManager({ app, i18n: app.i18n, logger: app.logger }, app.db.options);
    try {
      // No tolerance or automatic fallback: the caller separately verifies
      // both the database fingerprint and the recovered attachment.
      stage = mode;
      await manager.restoreCLI(archive, password, false, true);
    } catch (error) {
      if (mode !== 'wrong' || error.message !== 'ERROR_DECRYPTING_PLS_CHECK_PASSWORD') throw error;
      return 'CF02_PASSWORD_REFUSED';
    }
    if (mode !== 'correct') throw new Error('Wrong password was not rejected');
    return 'CF02_RESTORE_RETURNED';
  } finally {
    try {
      await app.destroy();
    } catch (error) {
      stage = 'cleanup';
      throw error;
    }
  }
}

exercise().then((message) => {
  fs.writeSync(1, message + '\n');
  process.exit(0);
}, () => {
  // Never copy upstream diagnostics, configuration or row data to CI logs.
  fs.writeSync(1, 'CF02_FAILURE:' + stage + '\n');
  process.exit(1);
});

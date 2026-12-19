'use strict';

// CI-only admission in the same process as the unchanged native HTTP app.
const fs = require('node:fs');
const path = require('node:path');
const appPath = process.cwd();
const privatePath = path.dirname(appPath);
const fromApp = require('node:module').createRequire(path.join(appPath, 'package.json'));
const env = process.env;
const APP_PORT = 13004;
const SETTINGS = Object.freeze({
  log_statement: 'none',
  log_min_messages: 'panic',
  log_min_error_statement: 'panic',
  log_error_verbosity: 'terse',
  log_parameter_max_length: '0',
  log_parameter_max_length_on_error: '0',
  log_duration: 'off',
  log_min_duration_statement: '-1',
  log_min_duration_sample: '-1',
  log_statement_sample_rate: '0',
  log_transaction_sample_rate: '0',
});

let stage = 21;
function requireCondition(test) {
  if (!test) throw Error('fixed credential fixture admission');
}

async function main() {
  requireCondition(process.platform === 'linux' && process.getuid() !== 0 &&
    path.basename(appPath) === 'app' && fs.realpathSync(appPath) === appPath &&
    env.APP_ENV_PATH === path.join(privatePath, 'runtime.env') &&
    env.STORAGE_PATH === path.join(privatePath, 'storage') && !('NODE_OPTIONS' in env));
  const logRoot = path.join(env.STORAGE_PATH, 'logs');
  const logRootStat = fs.statSync(logRoot);
  requireCondition(fs.statfsSync(logRoot).type === 0x01021994 && logRootStat.isDirectory() &&
    logRootStat.uid === process.getuid() && (logRootStat.mode & 0o777) === 0o700);
  const sink = fs.statSync('/dev/null');
  for (const fd of [1, 2]) {
    const target = fs.fstatSync(fd);
    requireCondition(target.isCharacterDevice() && target.rdev === sink.rdev);
  }
  stage = 22;
  fromApp('@nocobase/cli-v1/src/util').initEnv();
  requireCondition(!('GITHUB_ACTIONS' in env) && env.NODE_OPTIONS === '--preserve-symlinks' &&
    env.LOGGER_SILENT === 'true' && env.LOGGER_TRANSPORT === 'console' &&
    env.DB_LOGGING === 'off' && env.DB_HOST === '127.0.0.1' && /^[0-9a-f]{128}$/.test(env.APP_KEY) &&
    /^otkrytie_ci_key_[0-9a-f]{16}$/.test(env.DB_DATABASE) && env.DB_USER === 'otkrytie_v2_ci' &&
    env.APP_PORT === String(APP_PORT) && env.APP_HOST === '127.0.0.1');
  stage = 23;
  const { AppSupervisor, Gateway, runPluginStaticImports } = fromApp('@nocobase/server');
  await runPluginStaticImports();
  const app = AppSupervisor.getInstance().bootMainApp(await fromApp('@nocobase/app/lib/config').getConfig());
  await app.runAsCLI(['start'], { throwError: true, from: 'user' });
  stage = 24;
  const Console = fromApp('winston').transports.Console;
  const isDiscarded = logger => logger && logger.silent === true && logger.transports.length === 1 &&
    logger.transports[0] instanceof Console;
  const [systemSink] = app.log.transports;
  requireCondition(isDiscarded(app.requestLogger) && isDiscarded(app.sqlLogger) && app.log.transports.length === 1 &&
    isDiscarded(systemSink.logger) && isDiscarded(systemSink.errorLogger));
  stage = 25;
  requireCondition(!app.auditManager.logger && !app.db.sequelize.options.logging);
  // Look only at effective logging and server identity through the actual
  // application DB connection. Never query a token or an authentication hash.
  stage = 26;
  const pairs = Object.keys(SETTINGS).map(k => "'" + k + "',current_setting('" + k + "')");
  const [[row]] = await app.db.sequelize.query(
    "SELECT current_database() db,current_user actor,current_setting('server_encoding') encoding," +
    " current_setting('server_version_num')::integer/10000 major," +
    " json_build_object(" + pairs.join(',') + ") settings," +
    " NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname LIKE '%audit%') no_audit," +
    " NOT EXISTS (SELECT 1 FROM ONLY public.workflows WHERE enabled IS TRUE) quiet_workflows");
  stage = 27;
  requireCondition(row.db === env.DB_DATABASE && row.actor === env.DB_USER &&
    row.encoding === 'UTF8' && row.major === 17 && row.no_audit === true && row.quiet_workflows === true &&
    Object.entries(SETTINGS).every(([k, v]) => row.settings[k] === v));
  stage = 28;
  app.requestLogger.info({ message: 'ci nonsecret logger silence witness' });
  // Witness has a fixed value, contains no console output or credentials.
  fs.writeFileSync(path.join(privatePath, 'stock-sink.ready'), 'stock-silent-v1\n', { flag: 'wx', mode: 0o600 });
  Gateway.getInstance().startHttpServer({ host: '127.0.0.1', port: APP_PORT });
}

main().catch(() => { process.exit(stage); });

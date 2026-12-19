'use strict';

// Test-only stock start; no backup function is called or replaced.
const fs = require('node:fs');
const path = require('node:path');
const appPath = process.cwd();
const privatePath = path.dirname(appPath);
const fromApp = require('node:module').createRequire(path.join(appPath, 'package.json'));
const env = process.env;
const methods = new Map([
  ['/api/auth:signIn', 'POST'],
  ['/api/attachments:create', 'POST'],
  ['/api/roles:check', 'GET'],
  ['/api/backupSettings:get/1', 'GET'],
  ['/api/backupSettings:update/1', 'POST'],
  ['/api/backups:list', 'GET'],
  ['/api/backups:taskStatus', 'GET'],
  ['/api/backups:download', 'GET'],
]);
let stage = 31;
function ensure(ok) {
  if (!ok) throw new Error('scheduled backup fixture admission');
}

async function main() {
  ensure(process.getuid() !== 0 && path.basename(appPath) === 'app' &&
    fs.realpathSync(appPath) === appPath &&
    env.APP_ENV_PATH === path.join(privatePath, 'runtime.env') &&
    env.STORAGE_PATH === path.join(privatePath, 'storage') &&
    env.APP_AES_SECRET_KEY_PATH === path.join(privatePath, 'home/stock-aes') &&
    !('APP_AES_SECRET_KEY' in env) && !('GITHUB_ACTIONS' in env) &&
    env.TZ === 'UTC' && env.LOGGER_TRANSPORT === 'file' && env.LOGGER_FORMAT === 'json');
  stage = 32;
  fromApp('@nocobase/cli-v1/src/util').initEnv();
  ensure(env.DB_HOST === '127.0.0.1' && env.APP_HOST === '127.0.0.1' &&
    env.APP_PORT === '13005' && /^[0-9a-f]{128}$/.test(env.APP_KEY) &&
    /^otkrytie_ci_sched_[0-9a-f]{16}_[pn]$/.test(env.DB_DATABASE) &&
    env.DB_USER === 'otkrytie_v2_ci' && env.WORKER_MODE !== '-' && env.DB_LOGGING === 'off');
  const { AppSupervisor, Gateway, isTransient, runPluginStaticImports } = fromApp('@nocobase/server');
  ensure(!isTransient());
  // Close the backend itself as well as the TLS proxy. No manual/CLI backup,
  // restore, settings create, or code route can reach the stock dispatcher.
  Gateway.registerRequestHandler((request, response) => {
    const raw = request.url || '';
    const pathname = raw.split('?', 1)[0];
    if (methods.get(pathname) === request.method) return false;
    response.statusCode = 404;
    response.end();
    return true;
  });
  stage = 33;
  await runPluginStaticImports();
  const app = AppSupervisor.getInstance().bootMainApp(await fromApp('@nocobase/app/lib/config').getConfig());
  await app.runAsCLI(['start'], { throwError: true, from: 'user' });
  stage = 34;
  const [rows] = await app.db.sequelize.query(
    "SELECT current_database() db,current_user actor,current_setting('server_encoding') encoding," +
    " current_setting('server_version_num')::integer/10000 major," +
    " NOT EXISTS (SELECT 1 FROM ONLY public.workflows WHERE enabled IS TRUE) quiet");
  const [row] = rows;
  const targets = [...app.db.collections.values()].filter(c => c.options.template === 'file').map(c => c.name);
  ensure(app.name === 'main' && app.pm.get('backups')?.enabled === true &&
    row.db === env.DB_DATABASE && row.actor === env.DB_USER && row.encoding === 'UTF8' &&
    row.major === 17 && row.quiet === true && targets.length === 1 && targets[0] === 'attachments' &&
    !fs.existsSync(path.join(env.STORAGE_PATH, 'apps/main/aes_key.dat')));
  fs.writeFileSync(path.join(privatePath, 'stock-schedule.ready'), 'main-pg17-native-file-attachments\n',
    { flag: 'wx', mode: 0o600 });
  Gateway.getInstance().startHttpServer({ host: '127.0.0.1', port: 13005 });
}

main().catch(() => process.exit(stage));

const { pool } = require('./pool');
const svc = require('./assetService');

// Prueba desde la terminal de lo que hará la API: agregar, cambiar y retirar activos (en Jira y en la base).
//
//   node --env-file=.env db/assetCli.js options
//   node --env-file=.env db/assetCli.js add --user=1 --name="Nginx lab" --type=Web --env=QAS --criticality=Low \
//        --architecture=Viajes --technology="Ubuntu 22.04" [--exposed] [--hostname=nginx01] [--ip=192.168.56.50] [--description="..."]
//   node --env-file=.env db/assetCli.js update --user=1 --id=5 --criticality=High --exposed=false
//   node --env-file=.env db/assetCli.js retire   --user=1 --id=5
//   node --env-file=.env db/assetCli.js activate --user=1 --id=5
//
// --user es el user_id de quien hace el cambio; debe tener rol editor (SOC o Admin).
const [command, ...rest] = process.argv.slice(2);
const flags = {};
for (const a of rest) {
  const m = a.match(/^--([^=]+)(?:=(.*))?$/);
  if (m) flags[m[1]] = m[2] === undefined ? true : m[2];
}

const MAP = {
  name: 'name', type: 'asset_type', env: 'environment', criticality: 'criticality', architecture: 'architecture',
  technology: 'technology', hostname: 'hostname', ip: 'ip', description: 'description', status: 'status', exposed: 'internet_exposed',
};
function fields() {
  const out = {};
  for (const [flag, field] of Object.entries(MAP)) if (flag in flags) out[field] = flags[flag];
  return out;
}

async function main() {
  try {
    if (command === 'options') {
      console.log(JSON.stringify(await svc.listOptions(), null, 2));
      return;
    }
    const user = Number(flags.user);
    if (!user) throw new Error('Falta --user=<user_id> (un usuario SOC o Admin)');
    const id = Number(flags.id);
    let result;
    if (command === 'add') result = await svc.createAsset(fields(), user);
    else if (command === 'update') result = await svc.updateAsset(id, fields(), user);
    else if (command === 'retire') result = await svc.retireAsset(id, user);
    else if (command === 'activate') result = await svc.activateAsset(id, user);
    else throw new Error('Comandos: options, add, update, retire, activate');
    console.table([result]);
  } catch (err) {
    console.error(`${err.code ? `[${err.code}] ` : ''}${err.message}`);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
}

main();
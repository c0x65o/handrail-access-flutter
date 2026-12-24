// Runs the Dart SDK against a real broker, with this process as the app backend.
// Set ACCESS_TEST_FLUTTER to a flutter binary (and ACCESS_TEST_PG).
import {mkdtempSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {vector,fixture} from '../../handrail-access-node/test/support/owner.mjs';
import {owner,possession,pin,message,hash} from '../../handrail-access-node/dist/v3/strict.js';
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { text as readAll } from "node:stream/consumers";
import * as browser from "../../handrail-access-node/dist/browser.js";
import { registerMaster, openKit } from "../../handrail-access-node/dist/v2/cold.js";
import { SoftAuthenticator, softMaster, startBroker } from "../../handrail-access/test/support/v2.mjs";

const flutter = process.env.ACCESS_TEST_FLUTTER;
test("Flutter SDK against a live broker", { skip: !flutter || !process.env.ACCESS_TEST_PG, timeout: 170000 }, async (t) => {
  const b = await startBroker();
  t.after(() => b.close());
  new SoftAuthenticator().install();
  const master = softMaster(), o = { url: b.url };
  const { id } = await registerMaster(b.url, b.bootstrap, master.credential, master.key);
  const client = await b.consumer("app");
  const tenant = await client.tenants.create({ externalId: "msp" });
  const who = { vaultId: (await client.vaults.create({ tenantId: tenant.id })).id, user: "owner" };
  const decode = (v) => ({ value: Buffer.from(v).toString() });
  const calls = {
    async setup() {
      const key = await browser.joinWithFidoKey(await client.devices.enroll({ ...who, kind: "fido2_prf" }), { ...o, label: "Key" });
      return { url: b.url, master: id, keyCode: key.code };
    },
    begin: ({ call, ...r }) => client.ceremonies.begin({ ...who, ...r }),
    raw: () => client.devices.enroll({ ...who, kind: "mobile_ecdh" }),
    verify: ({ receipt }) => client.ceremonies.verify(receipt),
    browserRead: async ({ item }) => decode((await browser.unsealItem(await client.items.get({ ...who, item }), item, o)).value),
    browserSeal: async ({ item, value }) => browser.sealItem(await client.items.put(who), { item, value, sensitivity: "protected" }, o),
    grant: async ({ item }) => (await client.grants.create({ ...who, item, audience: "ssh", reason: "Fix" })).ceremony,
    redeem: async ({ token }) => decode((await client.grants.redeem({ token, audience: "ssh" })).value),
    openKit: async ({ kit }) => decode(await openKit(JSON.parse(kit), "from-phone", master.key)),
  };
  const backend = createServer(async (req, res) => {
    try {
      const r = JSON.parse(await readAll(req));
      res.end(JSON.stringify(await calls[r.call](r)));
    } catch (e) {
      res.writeHead(500).end(String(e.stack));
    }
  }).listen(0, "127.0.0.1");
  await new Promise((ok) => backend.once("listening", ok));
  t.after(() => (backend.closeAllConnections(), backend.close()));
  const dir=mkdtempSync('/tmp/owner3-'),path=dir+'/vector.json',v=vector();
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  writeFileSync(path,JSON.stringify(v));
  const child = spawn(flutter, ["test", "--no-pub", "--reporter", "expanded"], {
    cwd: new URL("../", import.meta.url),
    env: { ...process.env, ACCESS_TEST_OWNER:path, ACCESS_TEST_BACKEND: "http://127.0.0.1:" + backend.address().port },
  });
  const output = Promise.all([readAll(child.stdout), readAll(child.stderr)]);
  const status = await new Promise((ok) => child.once("exit", ok));
  const log = (await output).join("\n");
  console.log(log);
  assert.equal(status, 0, log);
  assert.doesNotMatch(log, /skipped/i);
  owner(v.local,v.ticket,JSON.parse(readFileSync(path+'.approval')));
  const out=JSON.parse(readFileSync(path+'.dart'));
  possession(v.local,[v.local.policy.factors[2]],[out.proof]);
  assert.deepEqual(pin(v.local.policy,out.sealed),out.pin);
  for(const d of fixture().devices.slice(0,2)){
    assert.equal(d.usb.open(out.pin,d.f.id,out.sealed,n=>fixture().target.sign(message('current',[hash(out.pin),n]))).toString(),'dart-only');
  }
});

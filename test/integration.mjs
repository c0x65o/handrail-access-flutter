import {dual,password} from '../../handrail-access-node/test/support/dual.mjs';
import {key} from '../../handrail-access-node/test/support/owner.mjs';
import {anchor,readOffline,actionIntent} from '../../handrail-access-node/dist/v3/vault.js';
import {validateRecipient} from '../../handrail-access-node/dist/v3/strict.js';
import {setup,edit,itemPin,checkEdit,OwnerVault} from '../../handrail-access-node/dist/v3/vault.js';
// Runs the Dart SDK against a real broker, with this process as the app backend.
// Set ACCESS_TEST_FLUTTER to a flutter binary (and ACCESS_TEST_PG).
import {mkdtempSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {vector,fixture} from '../../handrail-access-node/test/support/owner.mjs';
import {StrictTarget} from '../../handrail-access-node/dist/v3/target.js';
import {StrictRelay,owner,possession,pin,message,hash} from '../../handrail-access-node/dist/v3/strict.js';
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
  const {policy,devices,target,session,pop}=fixture();
  const first=setup(policy.scope,[devices[0].f,devices[2].f]);
  const draft=edit(first,'create','node',Buffer.from([19]));
  const registration=await b.platform.register({externalId:'strict',name:'strict',origins:[]});
  const relay=new StrictRelay(b.url,'Bearer '+registration.consumerToken);
  const db=new StrictTarget(dir+'/vault.sqlite',target.secret);
  const vault=new OwnerVault(db,relay);
  let pending;
  calls.strictBegin=async({proof,draft})=>{
    const usb=devices[0];
    const proofs=[usb.usb.pair(first.head,usb.f.id),proof];
    await vault.provision(hash(first.head),first,proofs);
    const ticket=await vault.begin(draft,'owner',session.point);
    pending={ticket,head:draft.head};
    return {proofs,ticket};
  };
  calls.strictCommit=async({approval})=>{
    const {ticket,head}=pending;
    const change=await vault.commit(ticket,approval,pop(ticket),head);
    const snapshot=await vault.current();
    return {change,box:await relay.read(itemPin(snapshot,'dart').sealHash)};
  };
  calls.strictFresh=async({nonce})=>({signature:db.itemFreshness((await vault.current()).sealed,'dart',nonce)});
  writeFileSync(path+'.vault',JSON.stringify({...first,fingerprint:hash(first.head),draft,entry:itemPin(draft,'node')}));
  writeFileSync(path,JSON.stringify(v));
  const c=await dual(t,relay);
  const {usb}=c;
  await c.vault.apply(edit(c.initial,'create','node',Buffer.from([19])),'owner',usb.usb,usb.f.id);
  const current=await c.vault.current();
  // Public deterministic authenticator fixture material, local test files only.
  writeFileSync(path+'.dual',JSON.stringify({current,file:await c.vault.backup(0),
    signing:usb.signing.d,online:usb.wrap.d,secret:key('left/offline').d}));
  calls.dualBegin=async({draft,point})=>{
    const ticket=await c.vault.begin(draft,'owner',point);
    pending={ticket,head:draft.head};
    return ticket;
  };
  calls.dualCommit=async({approval,proof})=>{
    const {ticket,head}=pending;
    const change=await c.vault.commit(ticket,approval,proof,head);
    const snapshot=await c.vault.current();
    if(head.policy.revision===3)c.phoneSnapshot=await c.vault.backup(2);
    return {change,box:await relay.read(itemPin(snapshot,'dart').sealHash),cert:c.db.certificate()};
  };
  calls.dualBlock=({id})=>relay.readOffline(id);
  calls.dualRead=async({nonce,point})=>{
    const intent=actionIntent(await c.vault.current(),'dart','vault.read',hash(['read',nonce]),'owner',point,60);
    pending={ticket:c.db.begin(intent),intent,nonce};
    return pending.ticket;
  };
  calls.dualProof=({approval,proof})=>({signature:c.db.consumeRead(pending.ticket,approval,proof,pending.intent,pending.nonce)});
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
  const result=JSON.parse(readFileSync(path+'.return'));
  possession(first.head,[devices[2].f],[result.proof]);
  checkEdit(first,result.draft);
  const entry=itemPin(result.draft,'dart');
  assert.deepEqual(devices[0].usb.open(entry,devices[0].f.id,result.draft.items[0],
    n=>target.sign(message('current',[hash(entry),n]))),Buffer.from([27]));
  assert.deepEqual(await vault.open('dart',devices[0].usb,devices[0].f.id),Buffer.from([27]));
  const fromFlutter=JSON.parse(readFileSync(path+'.backup'));
  const head=(await c.vault.current()).head;
  assert.deepEqual(fromFlutter.blocks,c.phoneSnapshot.blocks);
  const {entries,created,format,...prior}=c.phoneSnapshot.manifest;
  assert.deepEqual(readOffline(fromFlutter,anchor(head),'dart',password,usb.usb,prior),Buffer.from([31]));
  assert.deepEqual(await c.vault.open('dart',usb.usb,usb.f.id,'owner'),Buffer.from([31]));
  const recipient=validateRecipient(c.scope,JSON.parse(readFileSync(path+'.recipient')));
  assert.equal(recipient.parent,prior.head);
  assert.deepEqual(readOffline(await c.vault.backup(3),anchor(head),'dart',password+'-next',usb.usb),Buffer.from([31]));
  db.close();
  const out=JSON.parse(readFileSync(path+'.dart'));
  possession(v.local,[v.local.policy.factors[2]],[out.proof]);
  assert.deepEqual(pin(v.local.policy,out.sealed),out.pin);
  for(const d of fixture().devices.slice(0,2)){
    assert.equal(d.usb.open(out.pin,d.f.id,out.sealed,n=>fixture().target.sign(message('current',[hash(out.pin),n]))).toString(),'dart-only');
  }
});

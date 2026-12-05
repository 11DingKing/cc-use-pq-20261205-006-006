// 交接院（yard）接续交接现场演示。
//
// 以真实本地文件操作走完：失联 -> 再打开已交接文件 -> 尝试暂存区续办（等待）
// -> 恢复 -> 撤回相遇 -> 处置范围查询 -> 重复交接。
// 服务端使用真实 mTLS（OpenSSL 合成证书），收件/交接/阅览全部通过
// bin/relay.js 子进程完成；只有发件入库与故障注入在本进程内驱动。
//
// 运行：npm run demo
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import {
  existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exchange } from '../lib/channel/client.js';
import { close, listen, newServer } from '../lib/channel/server.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { createRelay } from '../lib/relay.js';
import { seal } from '../lib/sealed/capsule.js';
import { prepareYard } from '../lib/yard/workspace.js';
import { localCertificates } from './local-certificates.js';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..');
const RELAY_CLI = join(REPO, 'bin', 'relay.js');
const root = join(REPO, 'yard-demo');
const pki = join(root, 'pki');
const db = join(root, 'relay.sqlite');
const journal = join(root, 'diary.sqlite');
const yard = join(root, 'yard');
const openingKey = join(root, 'opening.key');
const reopenDir = join(root, 'reopened');

const sha16 = (path) => createHash('sha256').update(readFileSync(path)).digest('hex').slice(0, 16);
const pad = (n) => String(n).padStart(8, '0');
const stagingName = (delivery) => `delivery-${pad(delivery)}.report`;

function banner(text) {
  console.log(`\n${'='.repeat(78)}\n${text}\n${'='.repeat(78)}`);
}
function step(title) {
  console.log(`\n── ${title}`);
}
function printJson(value) {
  console.log(JSON.stringify(value, null, 2));
}
function treeLines(directory, depth = 0) {
  if (!existsSync(directory)) {
    return [];
  }
  const lines = [];
  for (const name of readdirSync(directory).sort()) {
    const full = join(directory, name);
    const stats = statSync(full);
    const indent = '  '.repeat(depth);
    if (stats.isDirectory()) {
      lines.push(`${indent}${name}/`);
      lines.push(...treeLines(full, depth + 1));
    } else {
      const digest = name.endsWith('.report') ? `  sha256:${sha16(full)}…` : '';
      lines.push(`${indent}${name}  (${stats.size}B, mode ${(stats.mode & 0o777).toString(8)})${digest}`);
    }
  }
  return lines;
}
function showTree(title) {
  console.log(`\n[本地文件] ${title}`);
  console.log(treeLines(root).join('\n'));
}

function runCli(args) {
  const child = spawn(process.execPath, [RELAY_CLI, ...args], {
    cwd: REPO,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, NODE_NO_WARNINGS: '1' },
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  return once(child, 'close').then(([code]) => ({
    code,
    stdout: stdout.trim(),
    stderr: stderr.trim(),
    json: (() => {
      try {
        return JSON.parse(stdout);
      } catch {
        return null;
      }
    })(),
  }));
}

async function main() {
  let relay = null;
  let server = null;
  try {
  rmSync(root, { recursive: true, force: true });
  mkdirSync(pki, { recursive: true });
  mkdirSync(reopenDir, { recursive: true });
  prepareYard(yard);

  banner('联院密文交接站 · 交接院接续操作现场演示');
  console.log(`工作区（演示产物保留，可随时检查）: ${root}`);

  // ---- 0. PKI / 登记 / 通道 / 服务 -------------------------------------------------
  step('0. 生成短期合成 CA 与双方证书，登记经办，建立跨机构通道');
  const certs = localCertificates(pki);
  const keys = generateKeyPairSync('x25519');
  writeFileSync(openingKey, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });

  relay = createRelay({ database: db });
  relay.admin.enrol({
    operator: 'lab', institution: 'central-lab', role: 'sender',
    fingerprint: certificateFingerprint(certs.sender.cert),
  });
  relay.admin.enrol({
    operator: 'board', institution: 'review-center', role: 'recipient',
    fingerprint: certificateFingerprint(certs.receiver.cert),
  });
  const route = relay.admin.create({
    route: 'yard-review', sender: 'lab', recipient: 'board', purpose: 'review',
    sealingKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    maxLifetimeMs: 120_000, enabled: true,
  });
  console.log(`通道 ${route.route} 修订 #${route.revision}，用途 ${route.purpose}，最长 ${route.maxLifetimeMs}ms`);

  // 故障开关：下一次收件收讫调用在服务端落库前抛错，制造“已验密暂存但收讫未完成”。
  const fault = { drops: 0 };
  const service = {
    ...relay,
    acknowledge(peer, deliveryId, input) {
      if (fault.drops > 0) {
        fault.drops -= 1;
        throw new Error('demo injected: receipt interrupted after local staging');
      }
      return relay.acknowledge(peer, deliveryId, input);
    },
  };
  let address = null;
  let port = null;
  async function startNetwork() {
    server = newServer(service, certs.server, () => {});
    address = await listen(server, port ?? 0);
    port = Number(new URL(address).port);
  }
  async function stopNetwork() {
    if (server) {
      await close(server);
      server = null;
    }
  }
  await startNetwork();
  console.log(`真实 mTLS 交接站已启动: ${address}`);

  const rTls = ['--cert', certs.receiver.paths.cert, '--key', certs.receiver.paths.key,
    '--ca', certs.receiver.paths.ca];
  const sTls = ['--cert', certs.sender.paths.cert, '--key', certs.sender.paths.key,
    '--ca', certs.sender.paths.ca];
  const yardArgs = ['--journal', journal, '--yard', yard];

  // ---- 1. 三份报告入库 -------------------------------------------------------------
  step('1. 发件端封装并提交三份报告（R1/R2/R3）');
  const payloads = new Map();
  const deliveries = [];
  for (const [label, text] of [
    ['R1', '报告 R1：复核结论正常，已正式收讫并交接阅览端。'],
    ['R2', '报告 R2：本地验密完成并暂存；随后站点撤回该报告。'],
    ['R3', '报告 R3：在资格仍可核查时交接；交接之后才收到撤回。'],
  ]) {
    const bytes = Buffer.from(`yard-demo ${label}\n${text}\n`, 'utf8');
    const capsule = seal(bytes, route, {
      request: randomBytes(16).toString('hex'), expires: Date.now() + 110_000,
    });
    const response = await exchange(address, certs.sender, 'POST', '/v1/deliveries', capsule);
    assert.equal(response.status, 201, JSON.stringify(response.value));
    payloads.set(response.value.delivery, bytes);
    deliveries.push({ label, id: response.value.delivery });
    console.log(`${label} -> delivery #${response.value.delivery}  envelopeDigest ${response.value.envelopeDigest.slice(0, 24)}…`);
  }
  const [r1, r2, r3] = deliveries;
  const stagingPath = (item) => join(yard, 'staging', stagingName(item.id));

  // ---- 2. R1 正常领取、验密、收讫，落入暂存区 ---------------------------------------
  step('2. R1：collect 一次完成网络领取、本地解封验证、保存暂存、补办收讫');
  const r1Out = stagingPath(r1);
  let result = await runCli(['collect', '--address', address, ...rTls,
    '--opening-key', openingKey, '--journal', journal,
    '--delivery', String(r1.id), '--out', r1Out]);
  assert.equal(result.code, 0, `R1 collect failed: ${result.stderr}`);
  printJson(result.json);
  assert.deepEqual(readFileSync(r1Out), payloads.get(r1.id));
  console.log(`暂存文件: ${r1Out}`);

  // ---- 3. R2 / R3：验密暂存后收讫被故障打断 -----------------------------------------
  for (const item of [r2, r3]) {
    step(`3. ${item.label}：下载与本地验密成功、明文已写入暂存区；收讫请求被注入中断`);
    fault.drops = 1;
    const out = stagingPath(item);
    result = await runCli(['collect', '--address', address, ...rTls,
      '--opening-key', openingKey, '--journal', journal,
      '--delivery', String(item.id), '--out', out]);
    assert.notEqual(result.code, 0, `${item.label} collect should fail under injected fault`);
    console.log(`CLI 退出码 ${result.code}，stderr: ${result.stderr.split('\n').at(-1)}`);
    assert.ok(existsSync(out), `${item.label} staging file must exist`);
    assert.deepEqual(readFileSync(out), payloads.get(item.id));
    console.log(`暂存文件已保留: ${out}（${statSync(out).size}B，摘要 ${sha16(out)}…）`);
  }
  showTree('三份报告均在 staging/（R1 有正式收讫；R2/R3 停在收讫前）');

  // ---- 4. R1 接续交接 -> reading ----------------------------------------------------
  step('4. 接续交接 R1：handover 实时核查资格（服务端为 acknowledged 正式收讫）');
  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r1.id)]);
  assert.equal(result.code, 0, `R1 handover failed: ${result.stderr}`);
  assert.equal(result.json.decision, 'handed');
  printJson({ decision: result.json.decision, server: result.json.server,
    attestation: result.json.attestation, reading: result.json.reading });
  const r1Reading = result.json.reading.path;
  assert.deepEqual(readFileSync(r1Reading), payloads.get(r1.id));

  // ---- 5. R3 接续交接（live available） ---------------------------------------------
  step('5. 接续交接 R3：实时核查状态为 available（尚无收讫），当前资格可核查 -> 发布阅览区');
  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r3.id)]);
  assert.equal(result.code, 0, `R3 handover failed: ${result.stderr}`);
  assert.equal(result.json.decision, 'handed');
  assert.equal(result.json.attestation.kind, 'live-available');
  printJson({ decision: result.json.decision, server: result.json.server,
    attestation: result.json.attestation, reading: result.json.reading });
  const r3Reading = result.json.reading.path;
  assert.deepEqual(readFileSync(r3Reading), payloads.get(r3.id));

  // ---- 6. 重复交接 R1 ---------------------------------------------------------------
  step('6. 重复交接 R1：日记中已有交接记录，幂等返回 already-handed，不产生第二份文件');
  const readingReportsBefore = readdirSync(join(yard, 'reading')).filter((n) => n.endsWith('.report'));
  const inodeBefore = statSync(r1Reading).ino;
  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r1.id)]);
  assert.equal(result.code, 0, `duplicate R1 handover failed: ${result.stderr}`);
  assert.equal(result.json.decision, 'already-handed');
  const readingReportsAfter = readdirSync(join(yard, 'reading')).filter((n) => n.endsWith('.report'));
  assert.deepEqual(readingReportsAfter.sort(), readingReportsBefore.sort());
  assert.equal(statSync(r1Reading).ino, inodeBefore);
  console.log(`阅览区报告文件保持 ${readingReportsAfter.length} 份，R1 inode=${inodeBefore} 未变`);
  showTree('交接完成：reading/ 仅含已交出的 R1、R3 及各自 .basis.json 依据');

  // ---- 7. 短暂失联 ------------------------------------------------------------------
  step('7. 短暂失联：停止交接站进程（回环端口无人监听）');
  await stopNetwork();
  console.log(`已停止 ${address}；此后请求将得到 ECONNREFUSED`);

  // ---- 8a. 失联中再打开 R1 -----------------------------------------------------------
  step('8. 失联中① 值班室通过阅览入口再次打开此前已交接的 R1（离线、读 reading/ 与冻结依据）');
  const r1Reopen = join(reopenDir, 'R1-reopened.bin');
  result = await runCli(['read', ...yardArgs, '--journal', journal, '--delivery', String(r1.id),
    '--out', r1Reopen]);
  assert.equal(result.code, 0, `offline reopen R1 failed: ${result.stderr}`);
  printJson(result.json);
  assert.deepEqual(readFileSync(r1Reopen), payloads.get(r1.id));
  console.log(`重新打开的文件与原件逐字节一致: ${r1Reopen}`);

  step('8b. 失联中① 同样再次打开已交接的 R3');
  const r3Reopen = join(reopenDir, 'R3-reopened-offline.bin');
  result = await runCli(['read', '--yard', yard, '--journal', journal, '--delivery', String(r3.id),
    '--out', r3Reopen]);
  assert.equal(result.code, 0, `offline reopen R3 failed: ${result.stderr}`);
  assert.deepEqual(readFileSync(r3Reopen), payloads.get(r3.id));
  console.log(`R3 离线重开成功，摘要 ${sha16(r3Reopen)}…`);

  // ---- 8c. 失联中尝试续办 R2 -> waiting ---------------------------------------------
  step('9. 失联中② 值班室尝试办理只停在暂存区的 R2：handover 无法核查当前资格');
  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r2.id)]);
  assert.equal(result.code, 3, `R2 waiting should exit 3, got ${result.code}`);
  assert.equal(result.json.decision, 'waiting');
  printJson(result.json);
  assert.equal(existsSync(readingReportFor(yard, r2.id)), false);
  assert.ok(existsSync(stagingPath(r2)));
  console.log('结论：现在不能继续交接；须等网络恢复、当前资格达到可核查状态后重跑 handover。');

  // ---- 8d. 阅览入口拒绝暂存 R2 -------------------------------------------------------
  step('10. 失联中③ 阅览入口尝试打开暂存区 R2：按路径与按编号两种方式都被拒绝');
  result = await runCli(['read', '--yard', yard, '--file', stagingPath(r2)]);
  assert.notEqual(result.code, 0);
  console.log(`--file 暂存路径 -> 退出码 ${result.code}: ${result.stderr}`);
  result = await runCli(['read', '--yard', yard, '--journal', journal, '--delivery', String(r2.id)]);
  assert.notEqual(result.code, 0);
  console.log(`--delivery 未交接编号 -> 退出码 ${result.code}: ${result.stderr}`);

  showTree('失联期间：R2 仍只在 staging/；reopened/ 是离线重开的已交接文件');

  // ---- 9. 恢复 + 撤回相遇 -------------------------------------------------------------
  step('11. 网络恢复：同一端口重启交接站；发件端分别撤回 R2（暂存中）与 R3（已交接）');
  await startNetwork();
  assert.equal(address, `https://127.0.0.1:${port}`);
  console.log(`交接站已恢复: ${address}`);
  const withdrawInputs = new Map([
    [r2.id, join(root, 'withdraw-r2.json')],
    [r3.id, join(root, 'withdraw-r3.json')],
  ]);
  writeFileSync(withdrawInputs.get(r2.id), JSON.stringify({ reason: 'superseded-copy' }) + '\n');
  writeFileSync(withdrawInputs.get(r3.id), JSON.stringify({ reason: 'wrong-context' }) + '\n');
  for (const item of [r2, r3]) {
    result = await runCli(['call', '--address', address, ...sTls,
      '--path', `/v1/deliveries/${item.id}/withdraw`, '--method', 'POST',
      '--input', withdrawInputs.get(item.id)]);
    assert.equal(result.code, 0, `withdraw ${item.label} failed: ${result.stderr}`);
    assert.equal(result.json.status, 'withdrawn');
    console.log(`${item.label} (#${item.id}) 撤回已受理: ${result.json.status}，原因见输入文件`);
  }

  // ---- 12. 处置范围查询 ---------------------------------------------------------------
  step('12. 恢复后查询处置范围：yard dispositions 在线核对全部日记对象并固化撤回事实');
  result = await runCli(['yard', 'dispositions', ...yardArgs, '--address', address, ...rTls]);
  assert.equal(result.code, 0, `dispositions failed: ${result.stderr}`);
  printJson({
    online: result.json.online,
    sweep: result.json.sweep,
    scope: {
      handedRetained: result.json.scope.handedRetained.map((entry) => ({
        delivery: entry.delivery,
        attestation: entry.attestation?.kind ?? null,
        subsequentDisposition: entry.subsequentDisposition
          ? { status: entry.subsequentDisposition.status, reason: entry.subsequentDisposition.reason,
            eventId: entry.subsequentDisposition.eventId } : null,
      })),
      blockedInStaging: result.json.scope.blockedInStaging.map((entry) => ({
        delivery: entry.delivery, status: entry.serverStatus, reason: entry.reason,
        eventId: entry.eventId,
      })),
      awaitingEligibility: result.json.scope.awaitingEligibility.map((entry) => entry.delivery),
    },
  });
  const scope = result.json.scope;
  assert.equal(scope.blockedInStaging.length, 1);
  assert.equal(scope.blockedInStaging[0].delivery, r2.id);
  assert.equal(scope.blockedInStaging[0].reason, 'superseded-copy');
  const retainedR3 = scope.handedRetained.find((entry) => entry.delivery === r3.id);
  assert.ok(retainedR3, 'R3 must remain in handedRetained');
  assert.equal(retainedR3.subsequentDisposition.reason, 'wrong-context');
  const retainedR1 = scope.handedRetained.find((entry) => entry.delivery === r1.id);
  assert.ok(retainedR1, 'R1 must remain handed');
  assert.equal(retainedR1.subsequentDisposition, null);

  // ---- 13. 撤回后的办理 ---------------------------------------------------------------
  step('13. 撤回相遇后的办理：R2 交接被明确阻断；R3 重复交接仍按原记录返回');
  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r2.id)]);
  assert.equal(result.code, 2, `R2 blocked handover should exit 2, got ${result.code}`);
  assert.equal(result.json.decision, 'blocked');
  printJson({ decision: result.json.decision, blockedBy: result.json.blockedBy,
    guidance: result.json.guidance });
  assert.equal(existsSync(readingReportFor(yard, r2.id)), false);

  result = await runCli(['handover', '--address', address, ...rTls,
    ...yardArgs, '--delivery', String(r3.id)]);
  assert.equal(result.code, 0, `R3 duplicate after withdrawal failed: ${result.stderr}`);
  assert.equal(result.json.decision, 'already-handed');
  assert.equal(result.json.subsequentDisposition.reason, 'wrong-context');
  console.log(`R3 重复交接返回原交接记录；其后得知的撤回仅作标注，不追溯吊销已交出的依据`);

  step('13b. 撤回之后，阅览入口仍可凭冻结依据再次打开已交出的 R3');
  const r3After = join(reopenDir, 'R3-reopened-after-withdrawal.bin');
  result = await runCli(['read', '--yard', yard, '--journal', journal, '--delivery', String(r3.id),
    '--out', r3After]);
  assert.equal(result.code, 0, `R3 read after withdrawal failed: ${result.stderr}`);
  assert.deepEqual(readFileSync(r3After), payloads.get(r3.id));
  printJson({ opened: result.json.opened, delivery: result.json.delivery,
    attestation: result.json.attestation });

  // ---- 14. yard status ---------------------------------------------------------------
  step('14. 三阶段核对：yard status（网络领取 / 本地验证 / 已交阅览端）');
  result = await runCli(['yard', 'status', ...yardArgs]);
  assert.equal(result.code, 0, `yard status failed: ${result.stderr}`);
  printJson({
    counts: result.json.counts,
    items: result.json.items.map((item) => ({
      delivery: item.delivery,
      stages: item.stages,
      stagingExists: item.staging.exists,
      stagingDigestMatches: item.staging.contentDigestMatches,
      handed: item.handover ? { readingPath: item.handover.readingPath, handedAt: item.handover.handedAt,
        attestation: item.handover.basis?.attestation?.kind ?? null } : null,
      latestCheck: item.latestCheck,
      disposition: item.disposition ? { status: item.disposition.status, reason: item.disposition.reason } : null,
    })),
  });

  // ---- 15. 日记证据 ------------------------------------------------------------------
  step('15. 收件日记未删除：直接查询 diary.sqlite 中的交接、检查与处置证据');
  const diaryDb = new DatabaseSync(journal);
  try {
    const collections = diaryDb.prepare(
      'SELECT delivery, lease, CASE WHEN receipt IS NULL THEN 0 ELSE 1 END AS receipted '
      + 'FROM collections ORDER BY delivery').all();
    const handovers = diaryDb.prepare(
      'SELECT delivery, reading_path, handed_at FROM yard_handovers ORDER BY delivery').all();
    const checks = diaryDb.prepare(
      'SELECT delivery, outcome, server_status, reason FROM yard_checks ORDER BY id').all();
    const dispositions = diaryDb.prepare(
      'SELECT delivery, observed_status, reason, event_id FROM yard_dispositions ORDER BY delivery, observed_status').all();
    printJson({ collections, handovers, checks, dispositions });
    assert.equal(collections.length, 3);
    assert.equal(handovers.length, 2);
    assert.deepEqual(checks.map((c) => `${c.delivery}:${c.outcome}`), [
      `${r1.id}:handed`,
      `${r3.id}:handed`,
      `${r1.id}:already-handed`,
      `${r2.id}:waiting`,
      `${r2.id}:blocked`,
      `${r3.id}:already-handed`,
    ]);
    assert.ok(dispositions.some((d) => d.delivery === r2.id && d.reason === 'superseded-copy'));
    assert.ok(dispositions.some((d) => d.delivery === r3.id && d.reason === 'wrong-context'));
  } finally {
    diaryDb.close();
  }

  await stopNetwork();
  showTree('最终本地文件状态（演示工作区保留）');

  // ---- 16. 结论表 --------------------------------------------------------------------
  banner('演示结论：失联 / 恢复 / 重复交接 / 撤回相遇后的处置边界');
  const rows = [
    {
      report: `R1 (#${r1.id})`,
      claimed: '是（claim+download 事件）',
      verified: '是（collect 收讫 accepted）',
      handed: '是 → reading/delivery-00000001.report',
      encounter: '正常终态 acknowledged，撤回不可达',
      now: '失联中可离线重复打开；重复交接幂等',
      reader: '允许打开（依据 formal-receipt）',
    },
    {
      report: `R2 (#${r2.id})`,
      claimed: '是（已授权下载）',
      verified: '是（明文在 staging，摘要一致）',
      handed: '否（从未进入 reading/）',
      encounter: '失联时 handover=waiting；恢复后撤回 superseded-copy',
      now: 'handover=blocked（退出码 2），处置范围已入日记',
      reader: '拒绝（reading_area_only / not_handed）',
    },
    {
      report: `R3 (#${r3.id})`,
      claimed: '是（已授权下载）',
      verified: '是（明文在 staging，摘要一致）',
      handed: '是 → reading/delivery-00000003.report',
      encounter: 'handover 时 live-available；之后撤回 wrong-context',
      now: '已交出记录保留当时依据；撤回仅进处置范围标注',
      reader: '仍可凭冻结 basis 打开（依据 live-available）',
    },
  ];
  for (const row of rows) {
    console.log(`\n■ ${row.report}`);
    for (const [key, value] of Object.entries(row)) {
      if (key === 'report') {
        continue;
      }
      console.log(`  - ${key}: ${value}`);
    }
  }
  console.log(`\n产物目录: ${root}`);
  console.log('演示全部断言通过。');
  } catch (error) {
    console.error(`\n演示失败: ${error?.stack ?? error}`);
    process.exitCode = 1;
  } finally {
    if (server) {
      await close(server).catch(() => {});
      server = null;
    }
    if (relay) {
      relay.close();
      relay = null;
    }
  }
}

function readingReportFor(yardDir, delivery) {
  return join(yardDir, 'reading', `delivery-${pad(delivery)}.report`);
}

main().catch((error) => {
  console.error(`\n演示未能启动: ${error?.stack ?? error}`);
  process.exitCode = 1;
});

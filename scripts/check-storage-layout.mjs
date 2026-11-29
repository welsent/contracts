#!/usr/bin/env node
// Upgrade safety of contracts that change code at the same address (audit/INTERNAL_REVIEW.md WW-2): the storage
// layout of the current source must keep every variable of the deployed versions where it is — same slot, offset and
// type — and add new ones only after them. The deployed layout is kept in storage-layouts/<Contract>.json.
//   node scripts/check-storage-layout.mjs            check (CI, with Foundry)
//   node scripts/check-storage-layout.mjs --update   record the current layout — only when a new version is deployed
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
// The contracts that upgrade in place, by their source.
const CONTRACTS = [{ name: 'WelsentWallet', source: 'src/WelsentWallet.sol' }];

function layoutOf({ name, source }) {
  const raw = JSON.parse(execFileSync('forge', ['inspect', `${source}:${name}`, 'storageLayout', '--json'], { cwd: root, encoding: 'utf8' }));
  // A struct is described with its members (slot, offset, type), so reordering or retyping a field counts as a move;
  // a mapping or array — with its value type.
  const describe = (typeId) => {
    const type = raw.types[typeId];
    if (type.members) return `${type.label}{${type.members.map((member) => `${member.label}:${describe(member.type)}@${member.slot}+${member.offset}`).join(',')}}`;
    if (type.value) return `${type.label}[${describe(type.value)}]`;
    if (type.base) return `${type.label}[${describe(type.base)}]`;
    return type.label;
  };
  return raw.storage.map((entry) => ({ label: entry.label, slot: Number(entry.slot), offset: entry.offset, type: describe(entry.type) }));
}

const position = (entry) => entry.slot * 32 + entry.offset;
let failed = false;
for (const contract of CONTRACTS) {
  const file = `${root}storage-layouts/${contract.name}.json`;
  const current = layoutOf(contract);
  if (process.argv.includes('--update')) {
    writeFileSync(file, `${JSON.stringify(current, null, 2)}\n`);
    console.log(`${contract.name}: layout recorded (${current.length} variables)`);
    continue;
  }
  const deployed = JSON.parse(readFileSync(file, 'utf8'));
  const problems = [];
  for (const kept of deployed) {
    const now = current.find((entry) => entry.label === kept.label);
    if (!now) problems.push(`${kept.label} is gone (slot ${kept.slot})`);
    else if (now.slot !== kept.slot || now.offset !== kept.offset || now.type !== kept.type) {
      problems.push(`${kept.label} moved: ${kept.type} at ${kept.slot}+${kept.offset} → ${now.type} at ${now.slot}+${now.offset}`);
    }
  }
  const end = Math.max(...deployed.map(position));
  for (const added of current.filter((entry) => !deployed.some((kept) => kept.label === entry.label))) {
    if (position(added) <= end) problems.push(`${added.label} (new) sits among the deployed variables at ${added.slot}+${added.offset}: append it after them`);
  }
  if (problems.length > 0) {
    failed = true;
    console.error(`❌ ${contract.name}: an upgrade would corrupt the state of deployed wallets\n${problems.map((line) => `   - ${line}`).join('\n')}`);
  } else {
    console.log(`✅ ${contract.name}: storage layout compatible with the deployed version`);
  }
}
process.exit(failed ? 1 : 0);

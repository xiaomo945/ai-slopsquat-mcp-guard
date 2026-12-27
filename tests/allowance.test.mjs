import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import allowance from '../src/allowance.js';
test('fixed terms and recurring quota are distinct',()=>{
  assert.equal(allowance.formatAllowance('starter_pass',1000),'1,000 calls / 30 days');
  assert.equal(allowance.formatAllowance('team_pass_90d',15000),'15,000 calls / 90 days');
  assert.equal(allowance.formatAllowance('pro',10000),'10,000 calls / month');
  assert.equal(allowance.formatAllowance('unknown',0),'see plan limits');
});
test('public copy agrees on the shared IP allowance',()=>{
  for(const f of ['README.md','package.json','src/extension.js']){
    const text=fs.readFileSync(new URL('../'+f,import.meta.url),'utf8');
    assert.doesNotMatch(text,/5 free|5\/day|\/5 free|0\/5 live/);
    assert.match(text,/2(?: free calls)?\/day per IP/);
  }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { confirm1024, confirmHybrid } from '../lib/confirm-1024.mjs';

const profiles = [
  {suite: 'EN-PQ', public_key_bytes: 1184, ciphertext_bytes: 1088},
  {suite: 'EN-PQ-1024', public_key_bytes: 1568, ciphertext_bytes: 1568},
];

const summaryFor = profile => ({
  suite: profile.suite,
  keys_match: true,
  steps: 3,
  public_key_bytes: profile.public_key_bytes,
  ciphertext_bytes: profile.ciphertext_bytes,
});

const invalidFor = profile => {
  const valid = summaryFor(profile);
  return [
    ...Object.keys(valid).map(field => {
      const summary = {...valid};
      delete summary[field];
      return summary;
    }),
    Object.create(valid),
    {...valid, suite: 'UNKNOWN'},
    {...valid, suite: null},
    {...valid, keys_match: false},
    {...valid, keys_match: 1},
    {...valid, keys_match: 'true'},
    {...valid, steps: '3'},
    {...valid, steps: 2},
    {...valid, public_key_bytes: String(profile.public_key_bytes)},
    {...valid, ciphertext_bytes: String(profile.ciphertext_bytes)},
    {...valid, public_key_bytes: profile.public_key_bytes + 1},
    {...valid, ciphertext_bytes: profile.ciphertext_bytes + 1},
  ];
};

for (const profile of profiles) {
  test(`${profile.suite} has explicit hybrid and legacy results`, () => {
    const summary = summaryFor(profile);
    assert.equal(confirmHybrid(summary), true);
    assert.equal(confirm1024(summary), profile.suite === 'EN-PQ-1024');
  });

  test(`${profile.suite} rejects invalid metadata in both exports`, () => {
    for (const summary of invalidFor(profile)) {
      assert.equal(confirmHybrid(summary), false);
      assert.equal(confirm1024(summary), false);
    }
  });
}

test('both exports reject cross-profile lengths', () => {
  const [hybrid, legacy] = profiles;
  const summaries = [
    {
      ...summaryFor(hybrid),
      public_key_bytes: legacy.public_key_bytes,
      ciphertext_bytes: legacy.ciphertext_bytes,
    },
    {
      ...summaryFor(legacy),
      public_key_bytes: hybrid.public_key_bytes,
      ciphertext_bytes: hybrid.ciphertext_bytes,
    },
  ];
  for (const summary of summaries) {
    assert.equal(confirmHybrid(summary), false);
    assert.equal(confirm1024(summary), false);
  }
});

test('both exports reject null, empty, and unknown inputs', () => {
  for (const summary of [null, undefined, {}, [], 'EN-PQ']) {
    assert.equal(confirmHybrid(summary), false);
    assert.equal(confirm1024(summary), false);
  }
});

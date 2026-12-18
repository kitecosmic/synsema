// Same insertion-order tie break and full recount as bpe_compare.py.
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const { text, vocab } = JSON.parse(readFileSync(0, "utf8"));
const start = performance.now();
const words = new Map();
for (const [piece] of text.matchAll(/ ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+/gu)) {
  words.set(piece, (words.get(piece) ?? 0) + 1);
}
let sequences = Array.from(words, ([piece, n]) => [Array.from(Buffer.from(piece)), n]);
const merges = [];
const phases = { prep: (performance.now() - start) / 1000, count_and_select: 0, fuse: 0 };
for (let next = 256; next < vocab; next++) {
  const before = performance.now();
  const counts = new Map();
  for (const [ids, n] of sequences) {
    for (let i = 1; i < ids.length; i++) {
      const key = ids[i - 1] * vocab + ids[i];
      counts.set(key, (counts.get(key) ?? 0) + n);
    }
  }
  let best = -1, max = 1;
  for (const [key, n] of counts) {
    if (n > max) {
      best = key;
      max = n;
    }
  }
  const middle = performance.now();
  phases.count_and_select += (middle - before) / 1000;
  if (best === -1) break;
  const a = Math.floor(best / vocab), b = best % vocab;
  merges.push([a, b]);
  sequences = sequences.map(([ids, n]) => {
    const out = [];
    for (let i = 0; i < ids.length; i++) {
      if (ids[i] === a && ids[i + 1] === b) {
        out.push(next);
        i++;
      } else {
        out.push(ids[i]);
      }
    }
    return [out, n];
  });
  phases.fuse += (performance.now() - middle) / 1000;
}
console.log(JSON.stringify({ merges, phases_s: phases, train_s: (performance.now() - start) / 1000 }));

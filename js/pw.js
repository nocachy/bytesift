/**
 * ByteSift — local, zero-upload artifact analysis and Nostr reporting.
 * Copyright (C) 2026 ByteSift Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * ByteSift — NIP-13 Proof-of-Work web worker
 *
 * Protocol
 *   main -> worker : { type: 'mine', event, difficulty, startNonce = 0, step = 1 }
 *       event = UNSIGNED template with `pubkey` already set:
 *               { pubkey, created_at, kind, tags, content }
 *   worker -> main : { type: 'progress', hashes }              (periodic)
 *                    { type: 'found', nonce, id, event }       (event = template + ["nonce",n,d] tag, no id/sig)
 *                    { type: 'error', message }
 *
 * Several workers can mine the same event in parallel: give worker i
 * startNonce = i and step = N, then terminate() the rest when one reports 'found'.
 * Cancelling = worker.terminate().
 *
 * NIP-01 id = sha256( JSON.stringify([0, pubkey, created_at, kind, tags, content]) )
 * The nonce tag is appended LAST to the tags array, so the serialization below is
 * byte-identical to JSON.stringify of the final event.
 */
importScripts("sha256.umd.min.js"); // hash-wasm UMD build, same folder as this file

const BATCH = 20000;           // hashes per slice before yielding to the event loop
const PROGRESS_EVERY = 50000;  // hashes between progress messages
let hasher = null;

function leadingZeroBits(hex) {
    let bits = 0;
    for (let i = 0; i < hex.length; i++) {
        const nibble = parseInt(hex[i], 16);
        if (nibble === 0) { bits += 4; continue; }
        bits += Math.clz32(nibble) - 28;
        break;
    }
    return bits;
}

self.onmessage = async (e) => {
    const m = e.data || {};
    if (m.type !== 'mine') return;

    try {
        const { event, difficulty } = m;
        const step = m.step > 0 ? m.step : 1;
        let nonce = m.startNonce >= 0 ? m.startNonce : 0;

        if (!event || !/^[0-9a-f]{64}$/.test(event.pubkey || '')) {
            throw new Error('Event must include a 64-char hex pubkey before mining');
        }
        if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 64) {
            throw new Error('Difficulty must be an integer between 1 and 64');
        }

        if (!hasher) hasher = await hashwasm.createSHA256();

        // Drop any pre-existing nonce tag, then build the static part of the serialization once.
        const staticTags = (event.tags || []).filter(t => t[0] !== 'nonce');
        const tagsHead = staticTags.map(t => JSON.stringify(t)).join(',') + (staticTags.length ? ',' : '');
        const prefix = `[0,"${event.pubkey}",${event.created_at},${event.kind},[${tagsHead}`;
        const suffix = `],${JSON.stringify(event.content)}]`;
        const diffStr = String(difficulty);

        let hashes = 0;
        for (;;) {
            for (let i = 0; i < BATCH; i++) {
                const nonceTag = `["nonce","${nonce}","${diffStr}"]`;
                hasher.init();
                hasher.update(prefix + nonceTag + suffix);
                const id = hasher.digest('hex');
                hashes++;

                if (leadingZeroBits(id) >= difficulty) {
                    self.postMessage({
                        type: 'found',
                        nonce,
                        id,
                        event: {
                            pubkey: event.pubkey,
                            created_at: event.created_at,
                            kind: event.kind,
                            tags: [...staticTags, ['nonce', String(nonce), diffStr]],
                            content: event.content
                        }
                    });
                    return;
                }
                nonce += step;
            }
            if (hashes % PROGRESS_EVERY < BATCH) self.postMessage({ type: 'progress', hashes });
            await new Promise(r => setTimeout(r, 0)); // yield so terminate()/messages are never starved
        }
    } catch (err) {
        self.postMessage({ type: 'error', message: err && err.message ? err.message : String(err) });
    }
};
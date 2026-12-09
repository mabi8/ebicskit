/**
 * Example 6: sign an order that waits for a signature (VEU), with a signer the library does not hold.
 *
 *   npx tsx --tsconfig examples/tsconfig.json examples/veu-external-signer.ts
 *
 * EXPERIMENTAL, and not run against a bank: this runs against the in-process mock bank only
 * (docs/veu.md says what is unverified). The rule it shows: the library never signs a release. It forwards
 * a signature that `./veu-signer.ts` made. Delete the signer and this process cannot release anything.
 *
 * The steps, as in docs/veu.md:
 *   1. the signer makes the certificate in two steps; the keyring gets the public key and the certificate;
 *   2. key setup through the core client (INI from the public key, HIA, bank keys by typed hash);
 *   3. list the orders waiting, prepare, let the signer sign, submit.
 */
import { assembleSignatureCertificate, createClient, createKeyring, openKeyring, profiles, signatureCertificateTbs } from "ebicskit";
import type { BankKeyHashes, Keyring, KeysApi, Transport } from "ebicskit";
import { createVeuClient } from "ebicskit/veu";
import type { VeuClient, VeuOrder, VeuSignResult } from "ebicskit/veu";
import { isMain, memoryIo, type Io } from "./lib.js";
import { createExternalSigner, type ExternalSigner } from "./veu-signer.js";
import { startVeuMockBank, VEU_IDS } from "./veu-mock-bank.js";

const PASSPHRASE = "example passphrase, not a secret";

/** Step 1: a keyring whose A006 key is the signer's public key. The private key never enters the library. */
export async function externalKeyring(signer: ExternalSigner, commonName: string): Promise<Keyring> {
  const tbs = signatureCertificateTbs({ publicKey: signer.spki, subject: { commonName } });
  // Throws `invalid_signature` unless the signature verifies under the public key inside the TBS.
  const certificate = assembleSignatureCertificate(tbs, await signer.signPkcs1(tbs));
  // X002 and E002 are generated here; the A006 key is stored as public facts only.
  return createKeyring({ passphrase: PASSPHRASE, externalSignatureKey: { publicKey: signer.spki, certificate }, generate: { bits: 2048 } });
}

/** Step 2: INI (from the public key and certificate) and HIA; then, once the bank has released us, its keys. */
export async function setUpKeys(keys: KeysApi, io: Io, release: () => void, typed: () => BankKeyHashes): Promise<void> {
  await keys.sendIniHia(); // `keys.generate` is not called: it refuses for an external key
  io.log("INI and HIA sent. In real life: print the letter, sign it, post it, and wait for the bank.");
  release();
  await keys.fetchBankKeys();
  // Throws, and activates nothing, unless both typed hashes are the ones that arrived.
  const state = await keys.activateBankKeys(typed());
  io.log(`Bank keys: ${state.bank.status}`);
}

/**
 * Step 3: sign every order that waits for this subscriber. Returns the results. `sign` is the only thing
 * that holds a key: it gets the bytes to sign and returns a signature.
 */
export async function signWaitingOrders(veu: VeuClient, io: Io, sign: (toBeSigned: Uint8Array) => Promise<Uint8Array>): Promise<VeuSignResult[]> {
  const results: VeuSignResult[] = [];
  const waiting: readonly VeuOrder[] = await veu.list(); // HVZ: with each order's DataDigest
  io.log(`${waiting.length} order(s) waiting`);
  for (const order of waiting) {
    // `signing.ready` is false when this subscriber has already signed it.
    if (!order.signing.ready || order.dataDigest === null) continue;
    io.log(`order ${order.orderId}: ${order.service.service} ${order.service.msgName}, ${order.signing.done} of ${order.signing.required} signatures`);

    // Pure: no network. `toBeSigned` is the order's 32-byte digest.
    const request = veu.prepareSignature({ orderId: order.orderId, service: order.service, partnerId: order.partnerId, dataDigest: order.dataDigest });

    // The signature is made outside the library. A real signer shows a person what the order is first.
    const signature = await sign(request.toBeSigned);

    try {
      // Verifies under the keyring's external public key before any I/O, then sends HVE.
      const result = await veu.submitSignature(request, signature);
      io.log(`order ${order.orderId}: signature accepted (return code ${result.returnCode})`);
      results.push(result);
    } catch (error) {
      // `sent` is the line between "try again" and "look at the order in the bank's channel first".
      const sent = typeof error === "object" && error !== null && "sent" in error ? (error as { sent: unknown }).sent : undefined;
      io.log(sent === true ? `order ${order.orderId}: FAILED after the request left; check the order before signing again` : `order ${order.orderId}: FAILED; nothing left this machine`);
      throw error;
    }
  }
  return results;
}

/** All three steps against the mock bank. Returns what each did, for tests and for you. */
export async function runVeu(options: { bits?: number } = {}) {
  const mock = await startVeuMockBank();
  const io = memoryIo();
  const signer = await createExternalSigner(options.bits ?? 2048);
  const transport: Transport = mock.bank.transport;
  const host = { url: mock.bank.url, hostId: VEU_IDS.hostId };
  const subscriber = { partnerId: VEU_IDS.partnerId, userId: VEU_IDS.signer };

  let sealed: Uint8Array | undefined;
  const common = { host, subscriber, protocol: "H005" as const, profile: profiles.de, transport };

  const keyring = await externalKeyring(signer, VEU_IDS.signer);
  const core = createClient({ ...common, keyring, onKeyringChange: (bytes) => void (sealed = bytes) });
  await setUpKeys(core.keys, io, () => mock.release(), () => mock.bankLetterHashes());

  // The VEU client takes the keyring as the setup left it (bank keys active).
  if (sealed === undefined) throw new Error("the key setup did not hand over a sealed keyring");
  const veu = createVeuClient({ ...common, keyring: await openKeyring(sealed, { passphrase: PASSPHRASE }), onKeyringChange: () => undefined });

  const results = await signWaitingOrders(veu, io, (toBeSigned) => signer.signA006(toBeSigned));
  return { io, results, bank: mock.bank, signer };
}

if (isMain(import.meta.url)) {
  const { io, bank } = await runVeu({ bits: 2048 });
  for (const line of io.lines) process.stdout.write(`${line}\n`);
  for (const entry of bank.veu.queue()) process.stdout.write(`bank: order ${entry.orderId}, ${entry.signatures.length} of ${entry.required} signatures, released: ${String(entry.released)}\n`);
}

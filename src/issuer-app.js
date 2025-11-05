import { Bls12381G2KeyPair, BbsBlsSignature2020 } from "@mattrglobal/jsonld-signatures-bbs";
import pkg from "jsonld-signatures";
const { sign, purposes } = pkg;

import { getDocumentLoader } from "./loader.js";
import { getOrCreateKeyPair, loadForConstructor, getPublicKeyEntry } from "./keyManager.js";

import fs from "fs/promises";

async function run() {
    try {
        // 1) ensure key exists (generates and writes artifacts/issuer-keypair.json and issuer-public.json)
        const key = await getOrCreateKeyPair();

        // 2) build documentLoader (it will use the public-only artifact)
        const documentLoader = await getDocumentLoader();

        // 3) load input document (VC to be signed)
        const raw = await fs.readFile("./data/inputDocument.json", "utf8");
        const inputDocument = JSON.parse(raw);

        // 4) load key options for constructor (private)
        const ctorOptions = await loadForConstructor();
        if (!ctorOptions) throw new Error("Nenhuma keyPair disponível para uso na assinatura.");

        const keyPair = new Bls12381G2KeyPair(ctorOptions);

        // 5) sign
        const signedDocument = await sign(inputDocument, {
            suite: new BbsBlsSignature2020({ key: keyPair }),
            purpose: new purposes.AssertionProofPurpose(),
            documentLoader,
        });

        // 6) persist issued VC
        await fs.mkdir("./artifacts", { recursive: true });
        await fs.writeFile("./artifacts/issued-vc.json", JSON.stringify(signedDocument, null, 2), "utf8");

        console.log("VC emitida e salva em artifacts/issued-vc.json");
        console.log("Public key artifact (issuer-public.json) foi gerado/atualizado em artifacts/.");
    } catch (e) {
        console.error("Erro no issuer:", e);
        process.exit(1);
    }
}

run();
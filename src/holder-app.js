import { promises as fs } from "fs";
import { deriveProof, BbsBlsSignatureProof2020 } from "@mattrglobal/jsonld-signatures-bbs";
import { getDocumentLoader } from "./loader.js";
import revealDocument from "../data/deriveProofFrame.json" with { type: "json" };

/**
 * Este holder-app assume que artifacts/issued-vc.json já existe.
 * Ele deriva a apresentação (selective disclosure) e grava artifacts/presentation.json.
 */
async function run() {
    try {
        const issuedTxt = await fs.readFile("./artifacts/issued-vc.json", "utf8");
        const issued = JSON.parse(issuedTxt);

        const documentLoader = await getDocumentLoader();

        const derived = await deriveProof(issued, revealDocument, {
            suite: new BbsBlsSignatureProof2020(),
            documentLoader,
        });

        await fs.mkdir("./artifacts", { recursive: true });
        await fs.writeFile("./artifacts/presentation.json", JSON.stringify(derived, null, 2), "utf8");
        console.log("Apresentação derivada salva em artifacts/presentation.json");
    } catch (e) {
        console.error("Erro no holder:", e);
        process.exit(1);
    }
}

run();
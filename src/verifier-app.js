import { promises as fs } from "fs";
import { getDocumentLoader } from "./loader.js";
import pkg from "jsonld-signatures";
const { verify, purposes } = pkg;
import { BbsBlsSignature2020, BbsBlsSignatureProof2020 } from "@mattrglobal/jsonld-signatures-bbs";

export async function verifyDocument({ documentLoader, document, proofType = "full" } = {}) {
    if (!document) throw new Error("document is required");

    // choose suite based on proofType
    let suite;
    if (proofType === "full") {
        suite = new BbsBlsSignature2020();
    } else if (proofType === "derived") {
        suite = new BbsBlsSignatureProof2020();
    } else {
        throw new Error("unknown proofType");
    }

    const verified = await verify(document, {
        suite,
        purpose: new purposes.AssertionProofPurpose(),
        documentLoader,
    });

    return verified;
}

async function run() {
    try {
        const documentLoader = await getDocumentLoader();

        // verify full VC if exists
        try {
            const issuedTxt = await fs.readFile("./artifacts/issued-vc.json", "utf8");
            const issued = JSON.parse(issuedTxt);
            const verifyFull = await verifyDocument({ documentLoader, document: issued, proofType: "full" });
            console.log("verify full:", verifyFull);
        } catch (e) {
            console.warn("issued-vc.json não encontrado, pulando verificação full.");
        }

        // verify derived VP if exists
        try {
            const presTxt = await fs.readFile("./artifacts/presentation.json", "utf8");
            const pres = JSON.parse(presTxt);
            const verifyDerived = await verifyDocument({ documentLoader, document: pres, proofType: "derived" });
            console.log("verify derived:", verifyDerived);
        } catch (e) {
            console.warn("presentation.json não encontrado, pulando verificação derived.");
        }
    } catch (e) {
        console.error("Erro no verifier:", e);
        process.exit(1);
    }
}

run();
import {
    Bls12381G2KeyPair,
    BbsBlsSignature2020,
    BbsBlsSignatureProof2020,
    deriveProof,
} from "@mattrglobal/jsonld-signatures-bbs";

import pkg from "jsonld-signatures";
const { extendContextLoader, sign, verify, purposes } = pkg;

import inputDocument from "./data/inputDocument.json" with {type: "json"};
import keyPairOptions from "./data/keyPair.json" with {type: "json"};
import exampleControllerDoc from "./data/controllerDocument.json" with {type: "json"};
import bbsContext from "./data/bbs.json" with {type: "json"};
import revealDocument from "./data/deriveProofFrame.json" with {type: "json"};
import citizenVocab from "./data/citizenVocab.json" with {type: "json"};
import credentialContext from "./data/credentialsContext.json" with {type: "json"};
import suiteContext from "./data/suiteContext.json" with {type: "json"};


const documents = {
    "did:example:489398593#test": keyPairOptions,
    "did:example:489398593": exampleControllerDoc,
    "https://w3id.org/security/bbs/v1": bbsContext,
    "https://w3id.org/citizenship/v1": citizenVocab,
    "https://www.w3.org/2018/credentials/v1": credentialContext,
    "https://w3id.org/security/suites/jws-2020/v1": suiteContext,
};


const customLoader = (url) => {
    const context = documents[url];

    if (context) {
        return {
            contextUrl: null, // this is for a context via a link header
            document: context, // this is the actual document that was loaded
            documentUrl: url, // this is the actual context URL after redirects
        };
    }

    console.log(
        `Attempted to remote load context : '${url}', please cache instead`
    );
    throw new Error(
        `Attempted to remote load context : '${url}', please cache instead`
    );
};


async function main() {
    try {
        console.log("Iniciando processo...");

        const documentLoader = extendContextLoader(customLoader);

        console.log("\n--- 1. ASSINANDO A VC MESTRA (Artefato 5.3.1) ---");
        const keyPair = await new Bls12381G2KeyPair(keyPairOptions);

        const signedDocument = await sign(inputDocument, {
            suite: new BbsBlsSignature2020({ key: keyPair }),
            purpose: new purposes.AssertionProofPurpose(),
            documentLoader,
        });

        console.log(JSON.stringify(signedDocument, null, 2));
        console.log("--------------------------------------------------");

        //Verify the proof
        let verified = await verify(signedDocument, {
            suite: new BbsBlsSignature2020(),
            purpose: new purposes.AssertionProofPurpose(),
            documentLoader,
        });

        console.log("Verification result");
        console.log(JSON.stringify(verified, null, 2));

        //Derive a proof
        const derivedProof = await deriveProof(signedDocument, revealDocument, {
            suite: new BbsBlsSignatureProof2020(),
            documentLoader,
        });

        console.log("Derived proof")
        console.log(JSON.stringify(derivedProof, null, 2));

        //Verify the derived proof
        verified = await verify(derivedProof, {
            suite: new BbsBlsSignatureProof2020(),
            purpose: new purposes.AssertionProofPurpose(),
            documentLoader,
        });
        console.log("Verification result");
        console.log(JSON.stringify(verified, null, 2));

    } catch (e) {
        console.error("Ocorreu um erro:", e);
    }
}

main();

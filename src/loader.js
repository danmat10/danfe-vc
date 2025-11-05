import pkg from "jsonld-signatures";
const { extendContextLoader } = pkg;

import bbsContext from "../data/bbs.json" with { type: "json" };
import citizenVocab from "../data/citizenVocab.json" with { type: "json" };
import credentialContext from "../data/credentialsContext.json" with { type: "json" };
import suiteContext from "../data/suiteContext.json" with { type: "json" };
import exampleControllerDoc from "../data/controllerDocument.json" with { type: "json" };
import danfeVocab from "../data/danfeVocab.json" with { type: "json" };

import { getPublicKeyEntry } from "./keyManager.js";

/**
 * getDocumentLoader() now asks keyManager for the public key entry and injects only public fields.
 */
export async function getDocumentLoader() {
  const keyEntry = await getPublicKeyEntry();
  
  const documents = {
    "did:example:489398593": exampleControllerDoc,
    "https://w3id.org/security/bbs/v1": bbsContext,
    "https://w3id.org/citizenship/v1": citizenVocab,
    "https://www.w3.org/2018/credentials/v1": credentialContext,
    "https://w3id.org/security/suites/jws-2020/v1": suiteContext,
    "https://example.org/nfe-vocab/v1": danfeVocab,
  };

  if (keyEntry && keyEntry.id) {
    const publicEntry = {
      id: keyEntry.id,
      type: keyEntry.type || "Bls12381G2Key2020",
      controller: keyEntry.controller,
    };
    if (keyEntry.publicKeyBase58) publicEntry.publicKeyBase58 = keyEntry.publicKeyBase58;
    if (keyEntry.publicKeyBase64) publicEntry.publicKeyBase64 = keyEntry.publicKeyBase64;
    documents[keyEntry.id] = publicEntry;
    if (publicEntry.controller && !documents[publicEntry.controller]) {
      documents[publicEntry.controller] = exampleControllerDoc;
    }
  }

  const customLoader = (url) => {
    const doc = documents[url];
    if (doc) {
      return {
        contextUrl: null,
        document: doc,
        documentUrl: url,
      };
    }
    console.log(`Attempted to remote load context : '${url}', please cache instead`);
    throw new Error(`Attempted to remote load context : '${url}', please cache instead`);
  };

  return extendContextLoader(customLoader);
}
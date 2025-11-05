import { Bls12381G2KeyPair, BbsBlsSignature2020 } from "@mattrglobal/jsonld-signatures-bbs";
import pkg from "jsonld-signatures";
const { sign, purposes } = pkg;

import { getDocumentLoader } from "./loader.js";
import { getOrCreateKeyPair, loadForConstructor } from "./keyManager.js";

import fs from "fs/promises";
import { Parser } from "xml2js"; // <-- 1. Importar o Parser de XML
import { randomUUID } from "crypto"; // <-- 2. Importar para gerar IDs não-sensíveis

/**
 * Esta função é o "coração" da transformação.
 * Ela pega o JSON (convertido do XML) e o mapeia
 * para o payload da VC Mestra (DANFE-VC).
 */
// ...existing code...
function mapXmlToVcPayload(parsedXml) {
    // localizar nfeProc / infNFe em variantes comuns
    const nfeProc = parsedXml.nfeProc || parsedXml.NFeProc || parsedXml.nfeproc || parsedXml;
    let infNFe;
    if (nfeProc && nfeProc.NFe) {
        const nfe = Array.isArray(nfeProc.NFe) ? nfeProc.NFe[0] : nfeProc.NFe;
        infNFe = nfe.infNFe ? (Array.isArray(nfe.infNFe) ? nfe.infNFe[0] : nfe.infNFe) : undefined;
    } else {
        infNFe = nfeProc.infNFe ? (Array.isArray(nfeProc.infNFe) ? nfeProc.infNFe[0] : nfeProc.infNFe) : undefined;
    }
    if (!infNFe) throw new Error('Formato XML inesperado: infNFe não encontrado');

    // infProt (pode estar em nfeProc.protNFe)
    let infProt;
    if (nfeProc && nfeProc.protNFe) {
        const prot = Array.isArray(nfeProc.protNFe) ? nfeProc.protNFe[0] : nfeProc.protNFe;
        infProt = prot.infProt ? (Array.isArray(prot.infProt) ? prot.infProt[0] : prot.infProt) : undefined;
    } else {
        infProt = undefined;
    }

    const chaveAcesso = infProt && (Array.isArray(infProt.chNFe) ? infProt.chNFe[0] : infProt.chNFe);

    // dest / emit / total (suportando arrays ou objetos)
    const dest = infNFe.dest ? (Array.isArray(infNFe.dest) ? infNFe.dest[0] : infNFe.dest) : {};
    const emit = infNFe.emit ? (Array.isArray(infNFe.emit) ? infNFe.emit[0] : infNFe.emit) : {};
    const enderDest = dest.enderDest ? (Array.isArray(dest.enderDest) ? dest.enderDest[0] : dest.enderDest) : {};
    const total = infNFe.total ? (Array.isArray(infNFe.total) ? infNFe.total[0] : infNFe.total) : {};
    const icmsTot = total.ICMSTot ? (Array.isArray(total.ICMSTot) ? total.ICMSTot[0] : total.ICMSTot) : total;

    // NORMALIZAÇÃO: det pode ser array ou objeto — garantir array antes de map
    const det = infNFe.det ?? [];
    const detArray = Array.isArray(det) ? det : [det];
    const produtos = detArray.map(item => {
        const prod = item.prod ? (Array.isArray(item.prod) ? item.prod[0] : item.prod) : {};
        const nItem = (item.$ && item.$.nItem) || item.nItem || null;
        return {
            item: nItem,
            cProd: prod.cProd ? (Array.isArray(prod.cProd) ? prod.cProd[0] : prod.cProd) : null,
            xProd: prod.xProd ? (Array.isArray(prod.xProd) ? prod.xProd[0] : prod.xProd) : null,
            qCom: prod.qCom ? (Array.isArray(prod.qCom) ? prod.qCom[0] : prod.qCom) : null,
            vUnCom: prod.vUnCom ? (Array.isArray(prod.vUnCom) ? prod.vUnCom[0] : prod.vUnCom) : null,
            vProd: prod.vProd ? (Array.isArray(prod.vProd) ? prod.vProd[0] : prod.vProd) : null,
        };
    });

    const vcPayload = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://w3id.org/security/bbs/v1",
            "https://example.org/nfe-vocab/v1"
        ],
        "id": `urn:uuid:${randomUUID()}`,
        "type": ["VerifiableCredential", "DanfeNFeVC"],
        "issuanceDate": new Date().toISOString(),
        "credentialSubject": {
            "id": `urn:uuid:${randomUUID()}`,
            "chaveAcesso": chaveAcesso,
            "destinatario": {
                "nome": dest.xNome ? (Array.isArray(dest.xNome) ? dest.xNome[0] : dest.xNome) : undefined,
                "cpf": dest.CPF ? (Array.isArray(dest.CPF) ? dest.CPF[0] : dest.CPF) : undefined,
                "enderecoCompleto": enderDest ? `${enderDest.xLgr ? (Array.isArray(enderDest.xLgr) ? enderDest.xLgr[0] : enderDest.xLgr) : ''}, ${enderDest.nro ? (Array.isArray(enderDest.nro) ? enderDest.nro[0] : enderDest.nro) : ''}${enderDest.xCpl ? (' ' + (Array.isArray(enderDest.xCpl) ? enderDest.xCpl[0] : enderDest.xCpl)) : ''} - ${enderDest.xBairro ? (Array.isArray(enderDest.xBairro) ? enderDest.xBairro[0] : enderDest.xBairro) : ''}, ${enderDest.xMun ? (Array.isArray(enderDest.xMun) ? enderDest.xMun[0] : enderDest.xMun) : ''}/${enderDest.UF ? (Array.isArray(enderDest.UF) ? enderDest.UF[0] : enderDest.UF) : ''} - CEP: ${enderDest.CEP ? (Array.isArray(enderDest.CEP) ? enderDest.CEP[0] : enderDest.CEP) : ''}` : undefined
            },
            "emitente": {
                "cnpj": emit.CNPJ ? (Array.isArray(emit.CNPJ) ? emit.CNPJ[0] : emit.CNPJ) : undefined,
                "nome": emit.xNome ? (Array.isArray(emit.xNome) ? emit.xNome[0] : emit.xNome) : undefined
            },
            "produtos": {
                "listaItens": produtos
            },
            "totais": {
                "valorTotalNota": icmsTot.vNF ? (Array.isArray(icmsTot.vNF) ? icmsTot.vNF[0] : icmsTot.vNF) : undefined,
                "valorTotalTributos": icmsTot.vTotTrib ? (Array.isArray(icmsTot.vTotTrib) ? icmsTot.vTotTrib[0] : icmsTot.vTotTrib) : undefined
            }
        }
    };

    return vcPayload;
}
// ...existing code...


async function run() {
    try {
        // --- ETAPA 1: Carregar Chave e Loader (Igual) ---
        const key = await getOrCreateKeyPair();
        const documentLoader = await getDocumentLoader();
        const ctorOptions = await loadForConstructor();
        if (!ctorOptions) throw new Error("Nenhuma keyPair disponível para uso na assinatura.");

        const keyPair = new Bls12381G2KeyPair(ctorOptions);

        // --- ETAPA 2: Ler e Mapear o XML (Novo) ---
        console.log("Lendo arquivo nfe-source.xml...");
        const xmlData = await fs.readFile("./data/nfe-source.xml", "utf8");

        console.log("Fazendo parse do XML...");
        // Usamos 'explicitArray: false' para simplificar o JSON resultante
        const parser = new Parser({ explicitArray: false });
        const parsedXml = await parser.parseStringPromise(xmlData);

        console.log("Mapeando XML para o payload da VC Mestra (DANFE-VC)...");
        const inputDocument = mapXmlToVcPayload(parsedXml);

        // --- ETAPA 3: Assinar a VC (Igual) ---
        console.log("Assinando a VC Mestra...");
        const signedDocument = await sign(inputDocument, {
            suite: new BbsBlsSignature2020({ key: keyPair }),
            purpose: new purposes.AssertionProofPurpose(),
            documentLoader,
        });

        await fs.mkdir("./artifacts", { recursive: true });
        await fs.writeFile("./artifacts/issued-vc.json", JSON.stringify(signedDocument, null, 2), "utf8");

        console.log("\nSucesso!");
        console.log("VC Mestra (derivada do XML) foi emitida e salva em artifacts/issued-vc.json");

    } catch (e) {
        console.error("Erro no issuer:", e);
        process.exit(1);
    }
}

run();
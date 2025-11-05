const CONTEXTS = {
    "https://www.w3.org/2018/credentials/v1": {
        "@context": {
            "@version": 1.1,
            "@protected": true,
            id: "@id",
            type: "@type",
            // ... (contexto completo omitido por brevidade, mas o loader o pegará) ...
        },
    },
    "https://w3id.org/security/bbs/v1": {
        "@context": {
            "@version": 1.1,
            id: "@id",
            type: "@type",
            // ... (contexto completo omitido por brevidade) ...
        },
    },
};

// A VC Mestra (sem 'proof')
const vcMestra = {
    "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://w3id.org/security/bbs/v1",
        {
            "nfe-vocab": "http://example.org/nfe-vocab#",
            chaveAcesso: "nfe-vocab:chaveAcesso",
            destinatario: "nfe-vocab:destinatario",
            emitente: "nfe-vocab:emitente",
            produtos: "nfe-vocab:produtos",
            totais: "nfe-vocab:totais",
            nome: "http://schema.org/name",
            cpf: "nfe-vocab:cpf",
            enderecoCompleto: "http://schema.org/streetAddress",
            cnpj: "nfe-vocab:cnpj",
            listaItens: "nfe-vocab:listaItens",
            valorTotalNota: "nfe-vocab:valorTotalNota",
            valorTotalTributos: "nfe-vocab:valorTotalTributos",
        },
    ],
    id: "urn:uuid:1730799986.969116",
    type: ["VerifiableCredential", "DanfeNFeVC"],
    issuer: "did:example:sefaz:123456789", // O DID da SEFAZ
    issuanceDate: new Date().toISOString(),
    credentialSubject: {
        id: "urn:cpf:09022766977",
        chaveAcesso: "42250509376495000122550020074164281279280946",
        destinatario: {
            nome: "DANIEL MATTHES",
            cpf: "09022766977",
            enderecoCompleto:
                "RUA DOMINGOS FILOMENO, 108, APT 204 - PRAIA COMPRIDA, Sao Jose/SC - CEP: 88103430",
        },
        emitente: {
            cnpj: "09376495000122",
            nome: "BAZAM E PICHAU INFORMATICA LTDA",
        },
        produtos: {
            listaItens: [
                {
                    item: "1",
                    cProd: "52329",
                    xProd:
                        "Memoria Team Group T-Force Vulcan Z, 8GB (1x8GB), DDR4, 3200MHz, C16, Cinza, TLZGD48G3200HC16F01",
                    qCom: "1",
                    vUnCom: "108.69",
                    vProd: "108.69",
                },
            ],
        },
        totais: {
            valorTotalNota: "134.11",
            valorTotalTributos: "37.35",
        },
    },
};

// O "Frame" da VP-Logística (corrigido e minimizado)
const vpLogisticaFrame = {
    "@context": vcMestra["@context"],
    "@type": "VerifiableCredential",
    credentialSubject: {
        chaveAcesso: {},
        destinatario: {
            enderecoCompleto: {},
            cpf: { "@embed": "@never" },
            nome: { "@embed": "@never" },
        },
        emitente: { "@embed": "@never" },
        produtos: { "@embed": "@never" },
        totais: { "@embed": "@never" },
    },
};
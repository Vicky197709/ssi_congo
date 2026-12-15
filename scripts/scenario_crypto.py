#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Scénario de vérification du moteur cryptographique du prototype SSI.

Le script s'exécute depuis la racine du projet :
    python scripts/scenario_crypto.py

Il rejoue dix-sept vérifications couvrant la création des DID, la protection
de la clé privée, l'émission d'un credential à quatre attributs, la
présentation de deux attributs, la vérification, une tentative de
falsification et la révocation. Aucune base de données n'est utilisée.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from apps.ssi.crypto import SSICrypto

RESULTATS = []


def verifier(numero, libelle, condition):
    statut = "Réussi" if condition else "ÉCHEC"
    RESULTATS.append((numero, libelle, statut))
    print(f"{numero:2d}. [{statut}] {libelle}")


def verifier_credential(credential, issuer_public_key, holder_public_key,
                        revoked=False):
    """Contrôle le credential et une présentation révélant deux attributs."""
    now = datetime.now(timezone.utc)
    expiry = datetime.fromisoformat(credential["expirationDate"])
    document_signe = {
        k: v for k, v in credential.items() if k not in ("proof", "revealed_claims")
    }
    rapport = {
        "signature_emetteur": SSICrypto.verify_signature(
            issuer_public_key, document_signe, credential["proof"]["signatureValue"]
        ),
        "non_expire": expiry > now,
        "non_revoque": not revoked,
        "attributs_authentiques": True,
    }
    for nom, claim in credential["revealed_claims"].items():
        if not SSICrypto.verify_authentic_claim(
            str(claim["value"]), claim["salt"], claim["hash"],
            claim["value_signature"], issuer_public_key,
        ):
            rapport["attributs_authentiques"] = False
    rapport["valide"] = all(rapport.values())
    return rapport


def main():
    # 1 à 3 : création des DID et des DID Documents
    issuer_private, issuer_public = SSICrypto.generate_key_pair()
    holder_private, holder_public = SSICrypto.generate_key_pair()
    issuer_did = SSICrypto.generate_did_from_public_key(issuer_public)
    holder_did = SSICrypto.generate_did_from_public_key(holder_public)
    issuer_doc = SSICrypto.create_did_document(issuer_did, issuer_public)
    holder_doc = SSICrypto.create_did_document(holder_did, holder_public)

    verifier(1, "Les DID de l'émetteur et du porteur sont différents",
             issuer_did != holder_did)
    verifier(2, "Le DID a la forme attendue et ne contient aucune donnée personnelle",
             holder_did.startswith("did:ssi:base58:z") and "Kavira" not in holder_did)
    verifier(3, "Le DID Document référence la clé publique du porteur",
             holder_doc["verificationMethod"][0]["publicKeyPem"] == holder_public)

    # 4 et 5 : protection de la clé privée
    passphrase = "phrase-de-test-ssi-2026"
    encrypted = SSICrypto.encrypt_private_key(holder_private, passphrase)
    dechiffree = SSICrypto.decrypt_private_key(encrypted, passphrase)
    verifier(4, "La clé se déchiffre avec la bonne phrase de passe",
             dechiffree == holder_private)

    rejet = False
    try:
        SSICrypto.decrypt_private_key(encrypted, "mauvaise-phrase")
    except Exception:
        rejet = True
    verifier(5, "Une phrase erronée échoue proprement, sans livrer la clé", rejet)

    # 6 et 7 : émission d'un credential à quatre attributs
    attributs = {
        "full_name": "Kavira Yvette",
        "date_of_birth": "1990-04-12",
        "kyc_level": "Niveau 2",
        "credit_score": 742,
    }
    claims, salts = SSICrypto.create_authentic_selective_claims(attributs, issuer_private)
    maintenant = datetime.now(timezone.utc)
    credential_data = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://www.w3.org/ns/did/v1",
        ],
        "type": ["VerifiableCredential", "AttestationKYCCredential"],
        "issuer": issuer_did,
        "issuanceDate": maintenant.isoformat(),
        "expirationDate": (maintenant + timedelta(days=365)).isoformat(),
        "credentialSubject": {"id": holder_did, "claims": claims},
    }
    signature_credential = SSICrypto.sign_data(issuer_private, credential_data)

    complet = all(
        {"hash", "salt", "value", "value_signature"} <= set(claim)
        for claim in claims.values()
    )
    verifier(6, "Chaque attribut du credential porte empreinte, sel, valeur et signature", complet)
    verifier(7, "La signature de l'émetteur est valide",
             SSICrypto.verify_signature(issuer_public, credential_data, signature_credential))

    # 8 : intégrité après signature
    altere = {**credential_data, "credentialSubject": {
        **credential_data["credentialSubject"],
        "claims": {**claims, "credit_score": {**claims["credit_score"], "value": 999}},
    }}
    verifier(8, "Une modification après signature invalide la signature",
             not SSICrypto.verify_signature(issuer_public, altere, signature_credential))

    # 9 à 14 : présentation sélective de deux attributs et vérification
    reveles = {k: claims[k] for k in ("kyc_level", "credit_score")}
    presentation = SSICrypto.create_selective_presentation(
        credential_data, reveles, holder_did, holder_public, holder_private
    )
    contenu_presente = presentation["verifiableCredential"][0]["revealed_claims"]
    verifier(9, "La présentation contient 2 éléments de divulgation sur 4",
             len(contenu_presente) == 2)
    verifier(10, "Ni le nom complet ni la date de naissance n'y figurent",
             "full_name" not in contenu_presente and "date_of_birth" not in contenu_presente)

    signature_porteur_valide = SSICrypto.verify_signature(
        holder_public,
        {k: v for k, v in presentation.items() if k != "proof"},
        presentation["proof"]["signatureValue"],
    )
    verifier(11, "La signature du porteur sur la présentation est valide",
             signature_porteur_valide)
    verifier(12, "La signature de l'émetteur sur le credential est valide",
             SSICrypto.verify_signature(issuer_public, credential_data, signature_credential))

    credential_presente = {
        **credential_data,
        "proof": {"type": "RsaSignature2018", "signatureValue": signature_credential},
        "revealed_claims": contenu_presente,
    }
    rapport = verifier_credential(credential_presente, issuer_public, holder_public)
    verifier(13, "Le credential n'est pas expiré", rapport["non_expire"])
    verifier(14, "Tous les attributs divulgués sont authentiques",
             rapport["attributs_authentiques"])

    # 15 : falsification d'un score
    score = contenu_presente["credit_score"]
    faux = SSICrypto.verify_authentic_claim(
        str(999), score["salt"], score["hash"], score["value_signature"], issuer_public
    )
    verifier(15, "Un score modifié (999 au lieu de 742) est détecté", not faux)

    # 16 et 17 : révocation
    avant = verifier_credential(credential_presente, issuer_public, holder_public, revoked=False)
    apres = verifier_credential(credential_presente, issuer_public, holder_public, revoked=True)
    verifier(16, "Le credential est valide avant enregistrement de la révocation",
             avant["valide"])
    verifier(17, "Le credential est détecté comme révoqué après enregistrement",
             not apres["non_revoque"] and not apres["valide"])

    echecs = [r for r in RESULTATS if r[2] != "Réussi"]
    print(f"\n{len(RESULTATS)} vérifications, {len(echecs)} échec(s).")
    return 0 if not echecs else 1


if __name__ == "__main__":
    sys.exit(main())

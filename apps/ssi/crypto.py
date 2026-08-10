"""
Module de cryptographie pour le système SSI
Fonctionnalités:
- Génération de clés RSA-2048
- Chiffremennt de clé privée avec passphrase (AES-256-GCM)
- Signatures RSA PKCS1v15 + SHA-256
- JWT RS256
- Multihash + Base58 pour DIDs
- SD-JWT pour divulgation sélective
- Hashage SHA-256 avec sels
"""

import hashlib
import json
import base64
import secrets
import time
from typing import Tuple, Optional, Dict, Any, List
from datetime import datetime

import jwt
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

import multihash
import base58


class SSICrypto:
    """Classe centrale pour toutes les opérations cryptographiques SSI"""
    
    # ============ GÉNÉRATION DE CLÉS ============
    
    @staticmethod
    def generate_key_pair() -> Tuple[str, str]:
        """
        Génère une paire de clés RSA-2048
        Retourne: (private_key_pem, public_key_pem)
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return private_pem.decode('utf-8'), public_pem.decode('utf-8')
    
    # ============ CHIFFREMENT/DÉCHIFFREMENT ============
    
    @staticmethod
    def encrypt_private_key(private_key_pem: str, passphrase: str) -> str:
        """
        Chiffre la clé privée avec AES-256-GCM
        Retourne: salt + nonce + ciphertext (encodé en base64)
        """
        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        
        # Dérivation de la clé à partir de la passphrase
        key = hashlib.pbkdf2_hmac(
            'sha256',
            passphrase.encode('utf-8'),
            salt,
            100000,
            dklen=32
        )
        
        # Chiffrement
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, private_key_pem.encode('utf-8'), None)
        
        # Assemblage: salt + nonce + ciphertext
        encrypted = salt + nonce + ciphertext
        return base64.b64encode(encrypted).decode('utf-8')
    
    @staticmethod
    def decrypt_private_key(encrypted_pem: str, passphrase: str) -> str:
        """
        Déchiffre la clé privée avec la passphrase
        """
        encrypted_bytes = base64.b64decode(encrypted_pem.encode('utf-8'))
        
        salt = encrypted_bytes[:32]
        nonce = encrypted_bytes[32:44]
        ciphertext = encrypted_bytes[44:]
        
        # Dérivation de la clé
        key = hashlib.pbkdf2_hmac(
            'sha256',
            passphrase.encode('utf-8'),
            salt,
            100000,
            dklen=32
        )
        
        # Déchiffrement
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode('utf-8')
    
    # ============ SIGNATURES ============
    
    @staticmethod
    def sign_data(private_key_pem: str, data: Dict[str, Any]) -> str:
        """
        Signe des données avec RSA PKCS1v15 + SHA-256
        Retourne la signature en base64
        """
        private_key = serialization.load_pem_private_key(
            private_key_pem.encode('utf-8'),
            password=None
        )
        
        data_str = json.dumps(data, sort_keys=True)
        signature = private_key.sign(
            data_str.encode('utf-8'),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return base64.b64encode(signature).decode('utf-8')
    
    @staticmethod
    def verify_signature(
        public_key_pem: str,
        data: Dict[str, Any],
        signature: str
    ) -> bool:
        """
        Vérifie une signature RSA PKCS1v15 + SHA-256
        """
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8')
            )
            data_str = json.dumps(data, sort_keys=True)
            public_key.verify(
                base64.b64decode(signature.encode('utf-8')),
                data_str.encode('utf-8'),
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    @staticmethod
    def sign_jwt(private_key_pem: str, payload: Dict[str, Any]) -> str:
        """Signe un JWT avec RS256"""
        private_key = serialization.load_pem_private_key(
            private_key_pem.encode('utf-8'),
            password=None
        )
        return jwt.encode(payload, private_key, algorithm='RS256')
    
    @staticmethod
    def verify_jwt(public_key_pem: str, token: str) -> Optional[Dict[str, Any]]:
        """Vérifie un JWT et retourne le payload"""
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8')
            )
            return jwt.decode(token, public_key, algorithms=['RS256'])
        except Exception:
            return None
    
    # ============ HASHAGE ============
    
    @staticmethod
    def hash_value(value: str) -> str:
        """Hash SHA-256 d'une valeur"""
        return hashlib.sha256(value.encode('utf-8')).hexdigest()
    
    @staticmethod
    def hash_with_salt(value: str, salt: str) -> str:
        """Hash SHA-256 de valeur + sel"""
        return hashlib.sha256(f"{value}{salt}".encode('utf-8')).hexdigest()
    
    # ============ DIDS ============
    
    @staticmethod
    def generate_did_from_public_key(public_key_pem: str) -> str:
        """
        Génère un DID à partir de la clé publique uniquement
        Format: did:ssi:base58:z<multihash>
        """
        # Extraire la clé publique en DER
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8')
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # SHA-256 hash
        sha256_hash = hashlib.sha256(public_bytes).digest()
        
        # Base58 encode
        encoded = base58.b58encode(sha256_hash).decode('utf-8')
        
        return f"did:ssi:base58:z{encoded}"
    
    @staticmethod
    def generate_did_modern(public_key_pem: str) -> str:
        """
        Génère un DID avec un format moderne style Hyperledger
        Format: did:ssi:<hex_identifier>
        Plus lisible et sans référence explicite à l'encodage
        """
        # Extraire la clé publique en DER
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8')
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # SHA-256 hash
        sha256_hash = hashlib.sha256(public_bytes).digest()
        
        # Hex encode (plus lisible que base58)
        hex_encoded = sha256_hash.hexdigest()
        
        # Prendre les 16 premiers caractères pour un DID plus court
        short_id = hex_encoded[:16]
        
        return f"did:ssi:{short_id}"
    
    @staticmethod
    def create_did_document(
        did: str,
        public_key_pem: str,
        service_endpoint: str = None
    ) -> Dict[str, Any]:
        """
        Crée un DID Document complet conforme W3C DID Core
        """
        # Extraire la clé publique en Multibase
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8')
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        public_key_multibase = base58.b58encode(public_bytes).decode('utf-8')
        
        doc = {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1"
            ],
            "id": did,
            "verificationMethod": [{
                "id": f"{did}#key-1",
                "type": "Ed25519VerificationKey2020",
                "controller": did,
                "publicKeyMultibase": public_key_multibase
            }],
            "authentication": [f"{did}#key-1"],
            "assertionMethod": [f"{did}#key-1"],
            "capabilityInvocation": [f"{did}#key-1"],
            "capabilityDelegation": [f"{did}#key-1"]
        }
        
        if service_endpoint:
            doc["service"] = [{
                "id": f"{did}#agent",
                "type": "DIDCommMessaging",
                "serviceEndpoint": service_endpoint
            }]
        
        return doc
    
    # ============ SD-JWT (DIVULGATION SÉLECTIVE) ============
    
    @staticmethod
    def create_selective_claims(
        attributes: Dict[str, Any]
    ) -> Tuple[Dict[str, Dict], Dict[str, str]]:
        """
        Crée des claims sélectifs avec sels
        Retourne: (claims_with_hashes, salts)
        
        NOTE: Pour garantir l'authenticité, l'issuer doit signer les valeurs en clair
        et non seulement les hashes. Le holder ne peut pas falsifier les valeurs
        car il ne connaît pas la clé privée de l'issuer.
        """
        claims = {}
        salts = {}
        
        for key, value in attributes.items():
            salt = secrets.token_hex(16)
            claim_hash = SSICrypto.hash_with_salt(str(value), salt)
            
            claims[key] = {
                "hash": claim_hash,
                "salt": salt,
                "value": value  # Stocker la valeur en clair pour vérification
            }
            salts[key] = salt
        
        return claims, salts
    
    @staticmethod
    def verify_revealed_claim(
        value: str,
        salt: str,
        stored_hash: str
    ) -> bool:
        """
        Vérifie qu'une valeur révélée correspond au hash stocké
        
        NOTE: Cette méthode seule ne garantit pas l'authenticité.
        Il faut aussi vérifier que la signature de l'issuer couvre la valeur originale.
        """
        return SSICrypto.hash_with_salt(value, salt) == stored_hash
    
    @staticmethod
    def create_authentic_selective_claims(
        attributes: Dict[str, Any],
        issuer_private_key_pem: str
    ) -> Tuple[Dict[str, Dict], Dict[str, str]]:
        """
        Crée des claims sélectifs authentiques avec signatures sur les valeurs
        Retourne: (claims_with_hashes_and_signatures, salts)
        
        Cette méthode garantit que le holder ne peut pas falsifier les valeurs
        car l'issuer signe chaque valeur individuellement.
        """
        claims = {}
        salts = {}
        
        for key, value in attributes.items():
            salt = secrets.token_hex(16)
            claim_hash = SSICrypto.hash_with_salt(str(value), salt)
            
            # Signer la valeur en clair avec la clé de l'issuer
            value_signature = SSICrypto.sign_data(
                issuer_private_key_pem,
                {"value": str(value), "salt": salt}
            )
            
            claims[key] = {
                "hash": claim_hash,
                "salt": salt,
                "value": value,  # Stocker la valeur en clair
                "value_signature": value_signature  # Signature de la valeur
            }
            salts[key] = salt
        
        return claims, salts
    
    @staticmethod
    def verify_authentic_claim(
        value: str,
        salt: str,
        stored_hash: str,
        value_signature: str,
        issuer_public_key_pem: str
    ) -> bool:
        """
        Vérifie qu'une valeur révélée est authentique :
        1. La valeur correspond au hash stocké
        2. La signature de l'issuer couvre la valeur originale
        
        Cette méthode garantit que le holder ne peut pas falsifier la valeur.
        """
        # 1. Vérifier que la valeur correspond au hash
        if not SSICrypto.verify_revealed_claim(value, salt, stored_hash):
            return False
        
        # 2. Vérifier que la signature de l'issuer est valide
        return SSICrypto.verify_signature(
            issuer_public_key_pem,
            {"value": value, "salt": salt},
            value_signature
        )
    
    @staticmethod
    def create_selective_presentation(
        credential_data: Dict[str, Any],
        revealed_attributes: Dict[str, Dict[str, Any]],
        holder_did: str,
        holder_public_key: str,
        holder_private_key: str
    ) -> Dict[str, Any]:
        """
        Crée une présentation sélective (SD-JWT)
        """
        presentation = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1"
            ],
            "type": ["VerifiablePresentation", "SelectiveDisclosurePresentation"],
            "holder": holder_did,
            "verifiableCredential": [{
                **credential_data,
                "revealed_claims": revealed_attributes
            }]
        }
        
        # Signer la présentation
        signature = SSICrypto.sign_data(holder_private_key, presentation)
        presentation["proof"] = {
            "type": "Ed25519Signature2020",
            "created": datetime.now().isoformat(),
            "proofPurpose": "authentication",
            "verificationMethod": f"{holder_did}#key-1",
            "signatureValue": signature
        }
        
        return presentation


    @staticmethod
    def verify_key_pair(private_key_pem: str, public_key_pem: str) -> bool:
        """
        Vérifie qu'une clé privée correspond bien à une clé publique
        Utilité : validation lors de la restauration de backup
        """
        try:
            # Charger les clés
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None
            )
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8')
            )
            
            # Signer une donnée test avec la clé privée
            test_data = {"test": "key_pair_verification"}
            signature = SSICrypto.sign_data(private_key_pem, test_data)
            
            # Vérifier avec la clé publique
            return SSICrypto.verify_signature(public_key_pem, test_data, signature)
        except Exception:
            return False

    # ============ UTILITAIRES COMPLÉMENTAIRES ============

def validate_did_format(did: str) -> bool:
    """Valide le format d'un DID (did:ssi:base58:z...)"""
    return did.startswith('did:ssi:base58:z') and len(did) > 20

def generate_schema_json(schema: dict) -> dict:
    """Génère un schéma au format JSON-LD"""
    return {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["Schema"],
        "id": f"urn:uuid:{schema['id']}",
        "name": schema['name'],
        "version": schema['version'],
        "attributes": schema['attributes']
    }

def generate_vc_json(
    issuer_did: str,
    holder_did: str,
    schema_name: str,
    schema_version: str,
    claims: Dict[str, Any],
    expires_at: datetime
) -> Dict[str, Any]:
    """Génère un credential JSON-LD conforme W3C"""
    return {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://www.w3.org/2018/credentials/examples/v1",
            "https://w3id.org/security/suites/ed25519-2020/v1"
        ],
        "id": f"urn:uuid:{secrets.token_hex(16)}",
        "type": ["VerifiableCredential"],
        "issuer": issuer_did,
        "issuanceDate": datetime.now().isoformat(),
        "expirationDate": expires_at.isoformat(),
        "credentialSubject": {
            "id": holder_did,
            "claims": claims
        }
    }

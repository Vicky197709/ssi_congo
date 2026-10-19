"""
Services métier pour le système SSI
- DIDManager: Création et gestion des DIDs
- SchemaManager: Gestion des schémas
- CredentialManager: Émission, révocation, vérification
- PresentationManager: Présentations sélectives
"""

import json
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
from django.db import transaction
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.core.cache import cache
from django.utils import timezone

from .models import (
    DID, Schema, VerifiableCredential,
    SelectivePresentation, PresentationRequest, RevocationRegistry, AuditLog
)
from .crypto import SSICrypto, generate_vc_json, validate_did_format
from .services_extra import NotificationService


def schema_attribute_names(schema) -> List[str]:
    """
    Retourne la liste des noms d'attributs d'un schéma.
    Les attributs peuvent être des chaînes ("name") ou des dicts ({'name': 'name', ...}).
    """
    names = []
    for attr in (schema.attributes or []):
        if isinstance(attr, dict):
            name = attr.get('name')
        else:
            name = attr
        if name:
            names.append(str(name))
    return names


def validate_schema_data(schema, data: Dict[str, Any]) -> None:
    """
    Valide que les données fournies couvrent les attributs du schéma.
    Un attribut déclaré 'required: False' peut être vide.
    """
    for attr in (schema.attributes or []):
        if isinstance(attr, dict):
            name = attr.get('name')
            required = attr.get('required', True)
        else:
            name = attr
            required = True
        if not name:
            continue
        value = data.get(name)
        if value is None or (required and str(value).strip() == ''):
            raise ValidationError(f"Attribut manquant: {name}")


def _decrypt_issuer_key(issuer_did: DID, issuer_passphrase: str) -> str:
    """
    Déchiffre la clé privée de l'issuer avec message d'erreur explicite
    en cas de passphrase incorrecte.
    """
    try:
        return issuer_did.get_private_key(issuer_passphrase or '')
    except Exception:
        raise ValidationError("Passphrase de l'issuer incorrecte")


class DIDManager:
    """Gestion des DIDs"""
    
    @staticmethod
    def create_did(
        user,
        passphrase: str,
        service_endpoint: str = None
    ) -> DID:
        """
        Crée un nouveau DID pour un utilisateur
        - Génère la paire de clés
        - Chiffre la clé privée avec la passphrase
        - Génère le DID à partir de la clé publique
        - Crée le DID Document
        """
        if hasattr(user, 'did'):
            raise ValidationError("Cet utilisateur a déjà un DID")
        
        if len(passphrase) < 12:
            raise ValidationError("La passphrase doit faire au moins 12 caractères")
        
        # 1. Générer les clés
        private_key, public_key = SSICrypto.generate_key_pair()
        
        # 2. Chiffrer la clé privée
        encrypted_private = SSICrypto.encrypt_private_key(private_key, passphrase)
        
        # 3. Générer le DID à partir de la clé publique (format base58)
        did_value = SSICrypto.generate_did_from_public_key(public_key)
        
        # 4. Créer le DID Document
        did_document = SSICrypto.create_did_document(
            did_value,
            public_key,
            service_endpoint
        )
        
        # 5. Créer le DID en base
        did = DID.objects.create(
            did=did_value,
            did_document=did_document,
            public_key=public_key,
            private_key_encrypted=encrypted_private,
            user=user
        )
        
        # 6. Log
        AuditLog.log(
            user=user,
            action='CREATE_DID',
            details=f"Création du DID {did_value}"
        )
        
        return did
    
    @staticmethod
    def resolve_did(did_value: str) -> Optional[Dict]:
        """
        Résout un DID en retournant son document
        Utilise le cache Django pour optimiser les résolutions fréquentes
        """
        cache_key = f"did_resolution_{did_value}"
        cached = cache.get(cache_key)
        if cached:
            return cached
        
        try:
            did = DID.objects.get(did=did_value, is_active=True)
            did_document = did.did_document
            # Mettre en cache pour 1 heure
            cache.set(cache_key, did_document, timeout=3600)
            return did_document
        except DID.DoesNotExist:
            return None
    
    @staticmethod
    def verify_did_ownership(did_value: str, public_key: str) -> bool:
        """Vérifie qu'une clé publique correspond à un DID"""
        try:
            did = DID.objects.get(did=did_value, is_active=True)
            return did.public_key == public_key
        except DID.DoesNotExist:
            return False


class SchemaManager:
    """Gestion des schémas"""
    
    @staticmethod
    def create_schema(
        issuer_did: DID,
        name: str,
        attributes: List[str],
        version: str = '1.0',
        description: str = ''
    ) -> Schema:
        """Crée un nouveau schéma"""
        if not attributes or len(attributes) == 0:
            raise ValidationError("Le schéma doit avoir au moins un attribut")
        
        schema = Schema.objects.create(
            name=name,
            version=version,
            attributes=attributes,
            description=description,
            issuer=issuer_did
        )
        
        AuditLog.log(
            user=issuer_did.user,
            action='CREATE_SCHEMA',
            details=f"Création du schéma {name} v{version} avec {len(attributes)} attributs"
        )
        
        return schema
    
    @staticmethod
    def update_schema(
        schema: Schema,
        attributes: List[str],
        version: str = None
    ) -> Schema:
        """Met à jour un schéma (nouvelle version)"""
        if version:
            schema.version = version
        else:
            # Incrémenter automatiquement
            parts = schema.version.split('.')
            major = int(parts[0])
            minor = int(parts[1]) + 1
            schema.version = f"{major}.{minor}"
        
        schema.attributes = attributes
        schema.save()
        
        return schema


class CredentialManager:
    """Gestion des credentials"""
    
    @staticmethod
    @transaction.atomic
    def issue_credential_from_request(
        credential_request,
        issuer_passphrase: str,
        expires_in_days: int = 365
    ) -> VerifiableCredential:
        """
        Émet un credential à partir d'une demande de credential
        Utilise les données déjà fournies dans la demande
        """
        issuer_did = credential_request.issuer
        holder_did = credential_request.holder
        schema = credential_request.schema
        credential_data = dict(credential_request.requested_data or {})
        
        # 1. Valider les données (attributs sous forme de chaînes ou de dicts)
        validate_schema_data(schema, credential_data)
        
        # 2. Déchiffer la clé de l'issuer (message clair si passphrase incorrecte)
        issuer_private_key = _decrypt_issuer_key(issuer_did, issuer_passphrase)
        
        # 3. Créer les claims sélectifs authentiques (SD-JWT)
        claims, salts = SSICrypto.create_authentic_selective_claims(
            credential_data,
            issuer_private_key
        )
        
        # 4. Signer chaque attribut individuellement
        signatures = {}
        for key, value in credential_data.items():
            claim_hash = SSICrypto.hash_with_salt(str(value), salts[key])
            signatures[key] = SSICrypto.sign_data(
                issuer_private_key,
                {"hash": claim_hash}
            )
        
        # 5. Créer le credential complet (W3C VC)
        expires_at = timezone.now() + timedelta(days=expires_in_days)
        vc_json = generate_vc_json(
            issuer_did.did,
            holder_did.did,
            schema.name,
            schema.version,
            claims,
            expires_at
        )
        
        # Ajouter les signatures individuelles
        vc_json["proofs"] = signatures
        
        # Signer l'ensemble du credential
        vc_json["proof"] = {
            "type": "Ed25519Signature2020",
            "created": datetime.now().isoformat(),
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"{issuer_did.did}#key-1",
            "signatureValue": SSICrypto.sign_data(
                issuer_private_key,
                vc_json
            )
        }
        
        # 6. Stocker le credential
        credential = VerifiableCredential.objects.create(
            credential_data=vc_json,
            schema=schema,
            issuer=issuer_did,
            holder=holder_did,
            expires_at=expires_at
        )
        
        # 7. Log
        AuditLog.log(
            user=issuer_did.user,
            action='ISSUE_VC',
            details=f"Émission du credential {credential.id} pour {holder_did.did} depuis demande {credential_request.id}"
        )
        
        # 8. Notifier le holder
        NotificationService.notify_new_credential(credential)
        
        return credential

    @staticmethod
    @transaction.atomic
    def issue_credential(
        issuer_did: DID,
        issuer_passphrase: str,
        holder_did_value: str,
        schema_id: str,
        credential_data: Dict[str, Any],
        expires_in_days: int = 365
    ) -> VerifiableCredential:
        """
        Émet un credential avec divulgation sélective (SD-JWT)
        Chaque attribut est hashé avec un sel et signé individuellement
        """
        # 1. Valider le holder
        try:
            holder_did = DID.objects.get(did=holder_did_value, is_active=True)
        except DID.DoesNotExist:
            raise ValidationError(f"Holder DID {holder_did_value} introuvable")
        
        # 2. Valider le schéma
        try:
            schema = Schema.objects.get(id=schema_id, is_active=True)
        except Schema.DoesNotExist:
            raise ValidationError(f"Schéma {schema_id} introuvable")
        
        if schema.issuer != issuer_did:
            raise ValidationError("Ce schéma n'appartient pas à l'émetteur")
        
        # 3. Valider les données (les attributs peuvent être des chaînes ou des dicts)
        validate_schema_data(schema, credential_data)
        
        # 4. Déchiffer la clé de l'issuer (message clair si passphrase incorrecte)
        issuer_private_key = _decrypt_issuer_key(issuer_did, issuer_passphrase)
        
        # 5. Créer les claims sélectifs authentiques (SD-JWT)
        # L'issuer signe chaque valeur individuellement pour garantir l'authenticité
        claims, salts = SSICrypto.create_authentic_selective_claims(
            credential_data,
            issuer_private_key
        )
        
        # 6. Signer chaque attribut individuellement (hash pour vérification rapide)
        signatures = {}
        for key, value in credential_data.items():
            claim_hash = SSICrypto.hash_with_salt(str(value), salts[key])
            signatures[key] = SSICrypto.sign_data(
                issuer_private_key,
                {"hash": claim_hash}
            )
        
        # 7. Créer le credential complet (W3C VC)
        expires_at = timezone.now() + timedelta(days=expires_in_days)
        vc_json = generate_vc_json(
            issuer_did.did,
            holder_did.did,
            schema.name,
            schema.version,
            claims,
            expires_at
        )
        
        # Ajouter les signatures individuelles
        vc_json["proofs"] = signatures
        
        # Signer l'ensemble du credential
        vc_json["proof"] = {
            "type": "Ed25519Signature2020",
            "created": datetime.now().isoformat(),
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"{issuer_did.did}#key-1",
            "signatureValue": SSICrypto.sign_data(
                issuer_private_key,
                vc_json
            )
        }
        
        # 8. Stocker le credential
        credential = VerifiableCredential.objects.create(
            credential_data=vc_json,
            schema=schema,
            issuer=issuer_did,
            holder=holder_did,
            expires_at=expires_at
        )
        
        # 9. Log
        AuditLog.log(
            user=issuer_did.user,
            action='ISSUE_VC',
            details=f"Émission du credential {credential.id} pour {holder_did.did}"
        )
        
        # 10. Notifier le holder
        NotificationService.notify_credential_issued(credential)
        
        return credential
    
    @staticmethod
    def revoke_credential(
        credential_id: str,
        issuer_did: DID,
        issuer_passphrase: str,
        reason: str = None
    ) -> VerifiableCredential:
        """Révoque un credential"""
        try:
            credential = VerifiableCredential.objects.get(id=credential_id)
        except VerifiableCredential.DoesNotExist:
            raise ValidationError("Credential introuvable")
        
        if credential.issuer != issuer_did:
            raise ValidationError("Vous n'êtes pas l'émetteur de ce credential")
        
        # Mettre à jour le statut
        credential.status = 'revoked'
        credential.revocation_reason = reason
        credential.revoked_at = timezone.now()
        credential.revoked_by = issuer_did
        credential.save()
        
        # Enregistrer dans le registre de révocation
        revocation_proof = SSICrypto.sign_data(
            _decrypt_issuer_key(issuer_did, issuer_passphrase),
            {
                "credential_id": str(credential.id),
                "revoked_at": credential.revoked_at.isoformat(),
                "reason": reason
            }
        )
        RevocationRegistry.objects.create(
            credential=credential,
            revoked_by=issuer_did,
            reason=reason,
            revocation_proof=revocation_proof
        )
        
        # Log
        AuditLog.log(
            user=issuer_did.user,
            action='REVOKE_VC',
            details=f"Révocation du credential {credential.id}: {reason}"
        )
        
        # Notifier le holder
        NotificationService.notify_credential_revoked(credential, reason)
        
        return credential
    
    @staticmethod
    def verify_credential_data(credential_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Vérifie un credential W3C VC brut (JSON) sans passer par la base de données.
        Utilisé par le verifier quand il colle le JSON d'un credential partagé.
        Retourne: {'valid': bool, 'reason': str, 'details': dict}
        """
        if not isinstance(credential_data, dict):
            return {'valid': False, 'reason': 'Format de credential invalide (JSON attendu)'}
        
        # 1. Récupérer l'issuer
        issuer_did_value = credential_data.get('issuer')
        if isinstance(issuer_did_value, dict):
            issuer_did_value = issuer_did_value.get('id')
        if not issuer_did_value:
            return {'valid': False, 'reason': 'Émetteur (issuer) manquant'}
        
        try:
            issuer = DID.objects.get(did=issuer_did_value, is_active=True)
        except DID.DoesNotExist:
            return {'valid': False, 'reason': "DID de l'issuer introuvable ou inactif"}
        
        # 2. Vérifier la signature globale
        proof = credential_data.get('proof') or {}
        signature = proof.get('signatureValue', '')
        if not signature:
            return {'valid': False, 'reason': 'Signature du credential absente'}
        
        vc_data = {k: v for k, v in credential_data.items() if k != 'proof'}
        if not SSICrypto.verify_signature(issuer.public_key, vc_data, signature):
            return {'valid': False, 'reason': 'Signature du credential invalide'}
        
        # 3. Vérifier l'expiration
        expiration = credential_data.get('expirationDate')
        if expiration:
            try:
                exp_dt = datetime.fromisoformat(str(expiration))
                if timezone.is_naive(exp_dt):
                    exp_dt = timezone.make_aware(exp_dt)
                if timezone.now() > exp_dt:
                    return {'valid': False, 'reason': 'Credential expiré'}
            except (ValueError, TypeError):
                return {'valid': False, 'reason': "Date d'expiration invalide"}
        
        # 4. Vérifier les signatures individuelles des attributs
        claims = ((credential_data.get('credentialSubject') or {}).get('claims')) or {}
        proofs = credential_data.get('proofs') or {}
        for key, claim in claims.items():
            if key not in proofs:
                return {'valid': False, 'reason': f'Aucune signature pour {key}'}
            claim_hash = claim.get('hash') if isinstance(claim, dict) else None
            if not claim_hash:
                return {'valid': False, 'reason': f'Attribut {key} incomplet'}
            if not SSICrypto.verify_signature(
                issuer.public_key,
                {"hash": claim_hash},
                proofs[key]
            ):
                return {'valid': False, 'reason': f'Signature {key} invalide'}
        
        return {
            'valid': True,
            'reason': 'Credential valide',
            'details': {
                'issuer': issuer.did,
                'holder': credential_data.get('credentialSubject', {}).get('id'),
                'claims': list(claims.keys()),
                'expirationDate': expiration,
            }
        }

    @staticmethod
    def verify_credential(credential_id: str) -> Dict[str, Any]:
        """
        Vérifie un credential enregistré en base:
        signature globale, signatures des attributs, expiration et statut (révocation).
        Retourne: {'valid': bool, 'reason': str, 'details': dict}
        """
        try:
            credential = VerifiableCredential.objects.get(id=credential_id)
        except VerifiableCredential.DoesNotExist:
            return {'valid': False, 'reason': 'Credential introuvable'}
        except (ValueError, TypeError):
            return {'valid': False, 'reason': 'Credential introuvable'}
        
        # 1. Vérifier l'intégrité cryptographique du VC brut
        result = CredentialManager.verify_credential_data(credential.credential_data)
        if not result['valid']:
            return result
        
        # 2. Vérifier le statut (active / révoqué / expiré)
        if not credential.is_valid():
            return {'valid': False, 'reason': f'Credential {credential.get_status_display()}'}
        
        result['details'].update({
            'id': str(credential.id),
            'status': credential.status,
        })
        return result


class PresentationManager:
    """Gestion des présentations sélectives (SD-JWT)"""
    
    @staticmethod
    @transaction.atomic
    def create_presentation(
        holder_did: DID,
        holder_passphrase: str,
        credential_ids: List[str],
        attributes_to_reveal: Dict[str, List[str]],
        verifier_did: DID = None,
        purpose: str = ''
    ) -> SelectivePresentation:
        """
        Crée une présentation (sélective ou complète) signée par le holder.

        - attributes_to_reveal[credential_id] = liste d'attributs à révéler.
          Liste vide => divulgation COMPLÈTE du credential.
        - Les valeurs révélées sont stockées en clair dans
          presentation_data['revealed_claims'][credential_id] pour que le
          verifier puisse les afficher et les vérifier.
        - La présentation est signée avec la clé privée du holder.
        """
        if not credential_ids:
            raise ValidationError("Au moins un credential est requis pour une présentation")
        
        # La passphrase sert à signer la présentation: erreur clair si absente
        try:
            holder_private_key = holder_did.get_private_key(holder_passphrase or '')
        except Exception:
            raise ValidationError("Passphrase du holder incorrecte ou wallet verrouillé")
        
        presentation_data = {
            "holder": holder_did.did,
            "presented_at": datetime.now().isoformat(),
            "purpose": purpose,
            "credentials": [],
            "revealed_claims": {}
        }
        
        for cred_id in credential_ids:
            try:
                credential = VerifiableCredential.objects.get(id=cred_id)
            except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
                raise ValidationError(f"Credential {cred_id} introuvable")
            
            if credential.holder != holder_did:
                raise ValidationError(f"Credential {cred_id} n'appartient pas au holder")
            
            if not credential.is_valid():
                raise ValidationError(
                    f"Le credential {credential.schema.name} n'est plus valide "
                    f"({credential.get_status_display()})"
                )
            
            # Attributs à révéler pour ce credential
            requested = attributes_to_reveal.get(str(cred_id))
            if requested is None:
                requested = attributes_to_reveal.get(cred_id)
            requested = [a for a in (requested or []) if a]
            
            claims = credential.get_credential_subject().get('claims', {}) or {}
            
            # Liste vide => divulgation entière du credential
            if not requested:
                requested = list(claims.keys())
            
            revealed = {}
            for key in requested:
                claim = claims.get(key)
                if claim is None:
                    raise ValidationError(
                        f"L'attribut '{key}' n'existe pas dans le credential {credential.schema.name}"
                    )
                if isinstance(claim, dict):
                    revealed[key] = {
                        "value": claim.get("value"),
                        "salt": claim.get("salt")
                    }
                else:
                    revealed[key] = {"value": claim, "salt": None}
            
            presentation_data["revealed_claims"][str(credential.id)] = revealed
            presentation_data["credentials"].append({
                "credential_id": str(credential.id),
                "schema": credential.schema.name,
                "schema_id": str(credential.schema.id),
                "issuer": credential.issuer.did,
                "issuer_signature": credential.credential_data.get('proof', {}).get('signatureValue'),
                "attributes": list(revealed.keys())
            })
        
        # Signer la présentation avec la clé du holder (preuve de possession)
        payload = {k: v for k, v in presentation_data.items() if k != 'proof'}
        presentation_data["proof"] = {
            "type": "Ed25519Signature2020",
            "created": datetime.now().isoformat(),
            "proofPurpose": "authentication",
            "verificationMethod": f"{holder_did.did}#key-1",
            "signatureValue": SSICrypto.sign_data(holder_private_key, payload)
        }
        
        # Créer la présentation
        presentation = SelectivePresentation.objects.create(
            holder=holder_did,
            presentation_data=presentation_data,
            purpose=purpose,
            verifier=verifier_did
        )
        
        # Associer les credentials
        for cred_id in credential_ids:
            credential = VerifiableCredential.objects.get(id=cred_id)
            presentation.credentials.add(credential)
        
        # Log
        AuditLog.log(
            user=holder_did.user,
            action='CREATE_PRESENTATION',
            details=f"Création d'une présentation avec {len(credential_ids)} credentials"
        )
        
        # Notifier le verifier qu'une présentation est arrivée à vérifier
        if verifier_did:
            NotificationService.notify_presentation_received(presentation)
        
        return presentation
    
    @staticmethod
    def verify_presentation(presentation_id: str) -> Dict[str, Any]:
        """
        Vérifie une présentation (SD-JWT):
        1. Signature du holder (possession de la clé)
        2. Chaque credential présenté (signature issuer, expiration, statut)
        3. Chaque attribut révélé (hash + signature de valeur de l'issuer)
        4. Si liée à une demande: tous les attributs demandés ont bien été révélés
        Retourne: {'valid': bool, 'reason': str, 'details': dict}
        """
        try:
            presentation = SelectivePresentation.objects.get(id=presentation_id)
        except (SelectivePresentation.DoesNotExist, ValueError, TypeError):
            return {'valid': False, 'reason': 'Présentation introuvable'}
        
        def _fail(reason, details=None):
            presentation.verified = False
            presentation.verification_details = {'valid': False, 'reason': reason, **(details or {})}
            presentation.save()
            AuditLog.log(
                user=presentation.verifier.user if presentation.verifier else None,
                action='FAILED_VERIFICATION',
                details=f"Présentation {presentation.id}: {reason}"
            )
            return {'valid': False, 'reason': reason, 'details': presentation.verification_details}
        
        presentation_data = presentation.presentation_data or {}
        
        # 1. Résoudre le DID du holder
        if not DIDManager.resolve_did(presentation.holder.did):
            return _fail("DID du holder introuvable ou inactif")
        
        revealed_all = presentation_data.get('revealed_claims', {}) or {}
        credentials = list(presentation.credentials.all())
        if not credentials:
            return _fail("Aucun credential dans la présentation")
        
        verified_claims = {}
        
        # 2. Vérifier chaque credential et chaque attribut révélé
        for credential in credentials:
            vc_result = CredentialManager.verify_credential(str(credential.id))
            if not vc_result['valid']:
                return _fail(f"Credential {credential.schema.name}: {vc_result['reason']}")
            
            revealed = revealed_all.get(str(credential.id), {}) or {}
            stored_claims = credential.get_credential_subject().get('claims', {}) or {}
            issuer_public_key = credential.issuer.public_key
            
            cred_verified = {}
            for key, revealed_claim in revealed.items():
                stored_claim = stored_claims.get(key)
                if not isinstance(stored_claim, dict) or not stored_claim.get('hash'):
                    return _fail(f"Attribut {key} absent du credential {credential.schema.name}")
                
                value = revealed_claim.get('value') if isinstance(revealed_claim, dict) else revealed_claim
                salt = stored_claim.get('salt')
                stored_hash = stored_claim.get('hash')
                value_signature = stored_claim.get('value_signature')
                
                if value is None or not salt or not value_signature:
                    return _fail(f"Attribut {key} incomplet dans la présentation")
                
                # La valeur révélée doit correspondre au hash signé par l'issuer
                if not SSICrypto.verify_authentic_claim(
                    str(value),
                    salt,
                    stored_hash,
                    value_signature,
                    issuer_public_key
                ):
                    return _fail(f"Attribut {key} falsifié ou invalide")
                
                cred_verified[key] = value
            
            verified_claims[str(credential.id)] = cred_verified
        
        # 3. Vérifier la signature du holder sur la présentation
        proof = presentation_data.get('proof') or {}
        signature = proof.get('signatureValue')
        if not signature:
            return _fail("Signature du holder absente sur la présentation")
        payload = {k: v for k, v in presentation_data.items() if k != 'proof'}
        if not SSICrypto.verify_signature(presentation.holder.public_key, payload, signature):
            return _fail("Signature du holder invalide")
        
        # 4. Si la présentation répond à une demande: tous les attributs demandés présents?
        try:
            presentation_request = presentation.presentation_request
        except PresentationRequest.DoesNotExist:
            presentation_request = None
        
        if presentation_request is not None:
            requirements = presentation_request.schema_requirements or {}
            creds_by_schema = {}
            for c in credentials:
                creds_by_schema.setdefault(str(c.schema.id), []).append(str(c.id))
            
            # a) Tous les attributs demandés ont bien été révélés
            for schema_id, required_attrs in requirements.items():
                cred_ids = creds_by_schema.get(str(schema_id), [])
                if not cred_ids:
                    return _fail(f"Aucun credential présenté pour le schéma {schema_id}")
                covered = set()
                for cred_id in cred_ids:
                    covered |= set((revealed_all.get(cred_id, {}) or {}).keys())
                missing = [a for a in required_attrs if a not in covered]
                if missing:
                    return _fail(
                        f"Présentation incomplète: attributs demandés non révélés: {', '.join(missing)}"
                    )
            
            # b) Aucun attribut non demandé ne doit être révélé (divulgation minimale)
            for credential in credentials:
                required = set(requirements.get(str(credential.schema.id), []))
                revealed = set((revealed_all.get(str(credential.id), {}) or {}).keys())
                extra = revealed - required
                if extra:
                    return _fail(
                        f"Divulgation excessive: attributs non demandés révélés: {', '.join(sorted(extra))}"
                    )
        
        # Tout est valide
        presentation.verified = True
        presentation.verified_at = timezone.now()
        presentation.verification_details = {
            'valid': True,
            'reason': 'Tous les attributs sont valides',
            'revealed_claims': verified_claims
        }
        presentation.save()
        
        # Log
        if presentation.verifier:
            AuditLog.log(
                user=presentation.verifier.user,
                action='VERIFY_PRESENTATION',
                details=f"Présentation {presentation.id} vérifiée avec succès"
            )
        
        # Notifier le holder du résultat
        NotificationService.notify_presentation_verified(presentation)
        
        return {
            'valid': True,
            'reason': 'Présentation vérifiée avec succès',
            'details': {'revealed_claims': verified_claims}
        }
    
    @staticmethod
    def create_presentation_request(
        verifier_did: DID,
        target_holder_did: DID,
        schema_requirements: Dict[str, List[str]],
        purpose: str,
        expires_in_hours: int = 24
    ) -> PresentationRequest:
        """
        Crée une demande de présentation et notifie le holder ciblé.
        schema_requirements: {schema_id: [attributs demandés]}
        """
        if not schema_requirements:
            raise ValidationError("La demande doit préciser au moins un schéma et ses attributs")
        
        request = PresentationRequest.objects.create(
            verifier=verifier_did,
            target_holder=target_holder_did,
            schema_requirements=schema_requirements,
            purpose=purpose,
            expires_at=timezone.now() + timedelta(hours=expires_in_hours)
        )
        
        AuditLog.log(
            user=verifier_did.user,
            action='REQUEST_PRESENTATION',
            details=f"Demande de présentation {request.id} à {target_holder_did.did}"
        )
        
        # Notifier le holder
        NotificationService.notify_presentation_request(request)
        
        return request

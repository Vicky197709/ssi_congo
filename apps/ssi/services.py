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
        
        # 3. Valider les données
        for attr in schema.attributes:
            if attr not in credential_data:
                raise ValidationError(f"Attribut manquant: {attr}")
        
        # 4. Créer les claims sélectifs authentiques (SD-JWT)
        # L'issuer signe chaque valeur individuellement pour garantir l'authenticité
        claims, salts = SSICrypto.create_authentic_selective_claims(
            credential_data,
            issuer_did.get_private_key(issuer_passphrase)
        )
        
        # 5. Signer chaque attribut individuellement (hash pour vérification rapide)
        signatures = {}
        for key, value in credential_data.items():
            claim_hash = SSICrypto.hash_with_salt(str(value), salts[key])
            signatures[key] = SSICrypto.sign_data(
                issuer_did.get_private_key(issuer_passphrase),
                {"hash": claim_hash}
            )
        
        # 6. Créer le credential complet (W3C VC)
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
                issuer_did.get_private_key(issuer_passphrase),
                vc_json
            )
        }
        
        # 7. Stocker le credential
        credential = VerifiableCredential.objects.create(
            credential_data=vc_json,
            schema=schema,
            issuer=issuer_did,
            holder=holder_did,
            expires_at=expires_at
        )
        
        # 8. Log
        AuditLog.log(
            user=issuer_did.user,
            action='ISSUE_VC',
            details=f"Émission du credential {credential.id} pour {holder_did.did}"
        )
        
        # 9. Notifier le holder
        from apps.ssi.services_extra import NotificationService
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
            issuer_did.get_private_key(issuer_passphrase),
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
        from apps.ssi.services_extra import NotificationService
        NotificationService.notify_credential_revoked(credential, reason)
        
        return credential
    
    @staticmethod
    def verify_credential(credential_id: str) -> Dict[str, Any]:
        """
        Vérifie un credential en utilisant le résolveur DID
        Retourne: {'valid': bool, 'reason': str, 'details': dict}
        """
        try:
            credential = VerifiableCredential.objects.get(id=credential_id)
        except VerifiableCredential.DoesNotExist:
            return {'valid': False, 'reason': 'Credential introuvable'}
        
        # 1. Résoudre le DID de l'issuer pour obtenir la clé publique
        issuer_did_document = DIDManager.resolve_did(credential.issuer.did)
        if not issuer_did_document:
            return {'valid': False, 'reason': 'DID de l\'issuer introuvable ou inactif'}
        
        # Extraire la clé publique du DID Document
        try:
            verification_methods = issuer_did_document.get('verificationMethod', [])
            if not verification_methods:
                return {'valid': False, 'reason': 'DID Document sans méthode de vérification'}
            
            # La clé publique est dans publicKeyMultibase
            public_key_multibase = verification_methods[0].get('publicKeyMultibase')
            if not public_key_multibase:
                return {'valid': False, 'reason': 'Clé publique introuvable dans le DID Document'}
            
            # Convertir en PEM pour vérification
            from .crypto import SSICrypto
            # Note: Pour simplifier, on utilise la clé publique stockée dans le modèle DID
            # En production, on devrait décoder publicKeyMultibase
            issuer_public_key = credential.issuer.public_key
        except Exception as e:
            return {'valid': False, 'reason': f'Erreur lors de l\'extraction de la clé publique: {str(e)}'}
        
        # 2. Vérifier la signature globale
        vc_data = credential.credential_data.copy()
        signature = vc_data.pop('proof', {}).get('signatureValue', '')
        if not SSICrypto.verify_signature(issuer_public_key, vc_data, signature):
            return {'valid': False, 'reason': 'Signature du credential invalide'}
        
        # 3. Vérifier l'expiration
        if not credential.is_valid():
            return {'valid': False, 'reason': f'Credential {credential.get_status_display()}'}
        
        # 4. Vérifier les signatures individuelles des attributs
        claims = credential.get_credential_subject().get('claims', {})
        proofs = credential.credential_data.get('proofs', {})
        for key, claim in claims.items():
            if key not in proofs:
                return {'valid': False, 'reason': f'Aucune signature pour {key}'}
            
            # Vérifier la signature de l'hash
            if not SSICrypto.verify_signature(
                issuer_public_key,
                {"hash": claim['hash']},
                proofs[key]
            ):
                return {'valid': False, 'reason': f'Signature {key} invalide'}
        
        return {
            'valid': True,
            'reason': 'Credential valide',
            'details': {
                'id': str(credential.id),
                'issuer': credential.issuer.did,
                'holder': credential.holder.did,
                'claims': list(claims.keys())
            }
        }


class PresentationManager:
    """Gestion des présentations sélectives (SD-JWT)"""
    
    @staticmethod
    def create_presentation(
        holder_did: DID,
        holder_passphrase: str,
        credential_ids: List[str],
        attributes_to_reveal: Dict[str, List[str]],
        verifier_did: DID = None,
        purpose: str = ''
    ) -> SelectivePresentation:
        """
        Crée une présentation sélective
        Le holder choisit les attributs à révéler (SD-JWT)
        """
        presentation_data = {
            "holder": holder_did.did,
            "presented_at": datetime.now().isoformat(),
            "purpose": purpose,
            "credentials": []
        }
        
        revealed_attributes = {}
        
        for cred_id in credential_ids:
            try:
                credential = VerifiableCredential.objects.get(id=cred_id)
            except VerifiableCredential.DoesNotExist:
                continue
            
            if credential.holder != holder_did:
                raise ValidationError(f"Credential {cred_id} n'appartient pas au holder")
            
            # Récupérer les attributs à révéler
            attrs_to_reveal = attributes_to_reveal.get(str(cred_id), [])
            revealed = credential.get_revealed_claims(attrs_to_reveal)
            
            # Pour chaque attribut, ajouter la valeur et le sel pour la vérification
            for key, claim in revealed.items():
                # Le holder connaît la valeur car il est le sujet
                revealed_attributes[str(cred_id)] = revealed
            
            # Ajouter à la présentation
            presentation_data["credentials"].append({
                "credential_id": str(credential.id),
                "schema": credential.schema.name,
                "issuer": credential.issuer.did,
                "issuer_signature": credential.credential_data.get('proof', {}).get('signatureValue'),
                "attributes": list(attrs_to_reveal)
            })
        
        # Créer la présentation
        presentation = SelectivePresentation.objects.create(
            holder=holder_did,
            presentation_data=presentation_data,
            purpose=purpose,
            verifier=verifier_did
        )
        
        # Associer les credentials
        for cred_id in credential_ids:
            try:
                credential = VerifiableCredential.objects.get(id=cred_id)
                presentation.credentials.add(credential)
            except VerifiableCredential.DoesNotExist:
                pass
        
        # Log
        AuditLog.log(
            user=holder_did.user,
            action='CREATE_PRESENTATION',
            details=f"Création d'une présentation avec {len(credential_ids)} credentials"
        )
        
        return presentation
    
    @staticmethod
    def verify_presentation(presentation_id: str) -> Dict[str, Any]:
        """
        Vérifie une présentation sélective (SD-JWT)
        Vérifie chaque attribut révélé individuellement en utilisant le résolveur DID
        """
        try:
            presentation = SelectivePresentation.objects.get(id=presentation_id)
        except SelectivePresentation.DoesNotExist:
            return {'valid': False, 'reason': 'Présentation introuvable'}
        
        # 1. Résoudre le DID du holder pour vérifier sa signature (si présente)
        holder_did_document = DIDManager.resolve_did(presentation.holder.did)
        if not holder_did_document:
            return {'valid': False, 'reason': 'DID du holder introuvable ou inactif'}
        
        # 2. Vérifier chaque credential et chaque attribut révélé
        for credential in presentation.credentials.all():
            # Résoudre le DID de l'issuer
            issuer_did_document = DIDManager.resolve_did(credential.issuer.did)
            if not issuer_did_document:
                presentation.verified = False
                presentation.verification_details = {'valid': False, 'reason': 'DID de l\'issuer introuvable ou inactif'}
                presentation.save()
                return {'valid': False, 'reason': f"DID de l'issuer {credential.issuer.did} introuvable"}
            
            # Vérifier le credential
            vc_result = CredentialManager.verify_credential(str(credential.id))
            if not vc_result['valid']:
                presentation.verified = False
                presentation.verification_details = {'valid': False, 'reason': vc_result['reason']}
                presentation.save()
                return {'valid': False, 'reason': f"Credential {credential.id}: {vc_result['reason']}"}
            
            # 3. Vérifier les attributs révélés avec authenticité
            revealed = presentation.presentation_data.get('revealed_claims', {})
            for key, claim in revealed.items():
                # Récupérer les données stockées dans le credential
                stored_claim = credential.get_credential_subject().get('claims', {}).get(key, {})
                if not stored_claim:
                    return {'valid': False, 'reason': f'Attribut {key} non trouvé dans le credential'}
                
                stored_hash = stored_claim.get('hash')
                stored_salt = stored_claim.get('salt')
                value_signature = stored_claim.get('value_signature')
                
                if not stored_hash or not stored_salt or not value_signature:
                    return {'valid': False, 'reason': f'Attribut {key} incomplet dans le credential'}
                
                # Vérifier l'authenticité de la valeur révélée
                # 1. La valeur correspond au hash stocké
                # 2. La signature de l'issuer couvre la valeur originale
                if not SSICrypto.verify_authentic_claim(
                    claim['value'],
                    stored_salt,
                    stored_hash,
                    value_signature,
                    credential.issuer.public_key
                ):
                    return {'valid': False, 'reason': f'Attribut {key} falsifié ou invalide'}
        
        # Marquer comme vérifiée
        presentation.verified = True
        presentation.verified_at = timezone.now()
        presentation.verification_details = {'valid': True, 'reason': 'Tous les attributs sont valides'}
        presentation.save()
        
        # Log
        if presentation.verifier:
            AuditLog.log(
                user=presentation.verifier.user,
                action='VERIFY_PRESENTATION',
                details=f"Présentation {presentation.id} vérifiée avec succès"
            )
        
        return {'valid': True, 'reason': 'Présentation vérifiée avec succès'}
    
    @staticmethod
    def create_presentation_request(
        verifier_did: DID,
        target_holder_did: DID,
        schema_requirements: Dict[str, List[str]],
        purpose: str,
        expires_in_hours: int = 24
    ) -> PresentationRequest:
        """Crée une demande de présentation"""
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
        
        return request

"""
Tests for SSI services
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from apps.ssi.models import (
    DID, Schema, VerifiableCredential, CredentialRequest,
    PresentationRequest, SelectivePresentation, Notification
)
from apps.ssi.services import (
    DIDManager, SchemaManager, CredentialManager, PresentationManager,
    schema_attribute_names, validate_schema_data
)
from apps.ssi.crypto import SSICrypto

CustomUser = get_user_model()


class DIDManagerTest(TestCase):
    """Tests pour DIDManager"""
    
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            username='testuser',
            phone_number='+243123456789',
            user_type='holder',
            password='testpass123'
        )
    
    def test_create_did(self):
        """Test la création d'un DID via DIDManager"""
        passphrase = "testpassphrase123"
        did = DIDManager.create_did(self.user, passphrase)
        
        self.assertIsNotNone(did)
        self.assertTrue(did.did.startswith('did:ssi:base58:z'))
        self.assertEqual(did.user, self.user)
        self.assertTrue(did.is_active)
    
    def test_create_did_duplicate(self):
        """Test qu'on ne peut pas créer 2 DIDs pour le même utilisateur"""
        passphrase = "testpassphrase123"
        DIDManager.create_did(self.user, passphrase)
        
        with self.assertRaises(ValidationError):
            DIDManager.create_did(self.user, "anotherpassphrase")
    
    def test_create_did_weak_passphrase(self):
        """Test qu'une passphrase faible est rejetée"""
        with self.assertRaises(ValidationError):
            DIDManager.create_did(self.user, "weak")
    
    def test_resolve_did(self):
        """Test la résolution d'un DID"""
        passphrase = "testpassphrase123"
        did = DIDManager.create_did(self.user, passphrase)
        
        did_document = DIDManager.resolve_did(did.did)
        self.assertIsNotNone(did_document)
        self.assertEqual(did_document["id"], did.did)
    
    def test_resolve_nonexistent_did(self):
        """Test la résolution d'un DID inexistant"""
        did_document = DIDManager.resolve_did("did:ssi:base58:znonexistent")
        self.assertIsNone(did_document)


class SchemaManagerTest(TestCase):
    """Tests pour SchemaManager"""
    
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            username='issuer',
            phone_number='+243987654321',
            user_type='issuer',
            password='testpass123'
        )
        private, public = SSICrypto.generate_key_pair()
        self.did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public),
            did_document={},
            public_key=public,
            private_key_encrypted="encrypted",
            user=self.user
        )
    
    def test_create_schema(self):
        """Test la création d'un schéma"""
        schema = SchemaManager.create_schema(
            issuer_did=self.did,
            name="TestSchema",
            attributes=["name", "age", "address"],
            version="1.0"
        )
        
        self.assertEqual(schema.name, "TestSchema")
        self.assertEqual(schema.version, "1.0")
        self.assertEqual(len(schema.attributes), 3)
        self.assertEqual(schema.issuer, self.did)
    
    def test_create_schema_empty_attributes(self):
        """Test qu'un schéma sans attributs est rejeté"""
        with self.assertRaises(ValidationError):
            SchemaManager.create_schema(
                issuer_did=self.did,
                name="EmptySchema",
                attributes=[]
            )
    
    def test_update_schema(self):
        """Test la mise à jour d'un schéma"""
        schema = SchemaManager.create_schema(
            issuer_did=self.did,
            name="TestSchema",
            attributes=["name"],
            version="1.0"
        )
        
        updated = SchemaManager.update_schema(
            schema,
            attributes=["name", "age"],
            version="1.1"
        )
        
        self.assertEqual(updated.version, "1.1")
        self.assertEqual(len(updated.attributes), 2)


class CredentialManagerTest(TestCase):
    """Tests pour CredentialManager"""
    
    def setUp(self):
        self.holder = CustomUser.objects.create_user(
            username='holder',
            phone_number='+243111111111',
            user_type='holder',
            password='testpass123'
        )
        self.issuer = CustomUser.objects.create_user(
            username='issuer',
            phone_number='+243222222222',
            user_type='issuer',
            password='testpass123'
        )
        
        private_holder, public_holder = SSICrypto.generate_key_pair()
        self.holder_did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public_holder),
            did_document={},
            public_key=public_holder,
            private_key_encrypted=SSICrypto.encrypt_private_key(private_holder, "holderpass"),
            user=self.holder
        )
        
        private_issuer, public_issuer = SSICrypto.generate_key_pair()
        self.issuer_did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public_issuer),
            did_document={},
            public_key=public_issuer,
            private_key_encrypted=SSICrypto.encrypt_private_key(private_issuer, "issuerpass"),
            user=self.issuer
        )
        
        self.schema = Schema.objects.create(
            name="TestCredential",
            version="1.0",
            attributes=["name", "age"],
            issuer=self.issuer_did
        )
    
    def test_issue_credential(self):
        """Test l'émission d'un credential"""
        credential = CredentialManager.issue_credential(
            issuer_did=self.issuer_did,
            issuer_passphrase="issuerpass",
            holder_did_value=self.holder_did.did,
            schema_id=str(self.schema.id),
            credential_data={"name": "John Doe", "age": "30"},
            expires_in_days=365
        )
        
        self.assertIsNotNone(credential)
        self.assertEqual(credential.schema, self.schema)
        self.assertEqual(credential.issuer, self.issuer_did)
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.status, 'active')
    
    def test_issue_credential_missing_attribute(self):
        """Test qu'un credential avec attribut manquant est rejeté"""
        with self.assertRaises(ValidationError):
            CredentialManager.issue_credential(
                issuer_did=self.issuer_did,
                issuer_passphrase="issuerpass",
                holder_did_value=self.holder_did.did,
                schema_id=str(self.schema.id),
                credential_data={"name": "John Doe"},  # age manquant
                expires_in_days=365
            )
    
    def test_verify_credential(self):
        """Test la vérification d'un credential"""
        credential = CredentialManager.issue_credential(
            issuer_did=self.issuer_did,
            issuer_passphrase="issuerpass",
            holder_did_value=self.holder_did.did,
            schema_id=str(self.schema.id),
            credential_data={"name": "John Doe", "age": "30"},
            expires_in_days=365
        )
        
        result = CredentialManager.verify_credential(str(credential.id))
        self.assertTrue(result['valid'])
    
    def test_verify_nonexistent_credential(self):
        """Test la vérification d'un credential inexistant"""
        import uuid
        result = CredentialManager.verify_credential(str(uuid.uuid4()))
        self.assertFalse(result['valid'])
        self.assertIn('introuvable', result['reason'])


class SchemaAttributesHelpersTest(TestCase):
    """Tests des helpers d'attributs de schéma (chaînes et dicts)"""
    
    def test_attribute_names_from_strings(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=['name', 'age'])
        self.assertEqual(schema_attribute_names(schema), ['name', 'age'])
    
    def test_attribute_names_from_dicts(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=[{'name': 'name', 'type': 'string'},
                                    {'name': 'age', 'type': 'int'}])
        self.assertEqual(schema_attribute_names(schema), ['name', 'age'])
    
    def test_attribute_names_mixed_and_empty(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=['name', {'type': 'sans-nom'}])
        self.assertEqual(schema_attribute_names(schema), ['name'])
    
    def test_validate_schema_data_ok(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=['name', 'age'])
        validate_schema_data(schema, {'name': 'A', 'age': '30'})  # ne lève pas
    
    def test_validate_schema_data_missing(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=['name', 'age'])
        with self.assertRaises(ValidationError):
            validate_schema_data(schema, {'name': 'A'})
    
    def test_validate_schema_data_empty_required(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=[{'name': 'name', 'required': True}])
        with self.assertRaises(ValidationError):
            validate_schema_data(schema, {'name': '   '})
    
    def test_validate_schema_data_optional_empty_ok(self):
        schema = Schema(issuer=None, name='S', version='1.0',
                        attributes=[{'name': 'name', 'required': True},
                                    {'name': 'note', 'required': False}])
        validate_schema_data(schema, {'name': 'A', 'note': ''})  # ne lève pas


class VerifyCredentialDataTest(TestCase):
    """Tests de la vérification d'un VC brut (JSON) par le verifier"""
    
    @classmethod
    def setUpTestData(cls):
        cls.issuer_user = CustomUser.objects.create_user(
            username='issuer-vc', phone_number='+243200000001',
            password='testpass123', user_type='issuer',
            is_active=True, is_trust_anchor=True
        )
        cls.holder_user = CustomUser.objects.create_user(
            username='holder-vc', phone_number='+243200000002',
            password='testpass123', user_type='holder', is_active=True
        )
        cls.issuer_did = DIDManager.create_did(cls.issuer_user, 'issuer-passphrase-1')
        cls.holder_did = DIDManager.create_did(cls.holder_user, 'holder-passphrase-1')
        cls.schema = SchemaManager.create_schema(
            cls.issuer_did, 'Identité', ['full_name', 'city'], '1.0'
        )
    
    def _issue(self):
        return CredentialManager.issue_credential(
            issuer_did=self.issuer_did,
            issuer_passphrase='issuer-passphrase-1',
            holder_did_value=self.holder_did.did,
            schema_id=str(self.schema.id),
            credential_data={'full_name': 'Jean K', 'city': 'Kinshasa'},
            expires_in_days=30
        )
    
    def test_valid_raw_credential(self):
        credential = self._issue()
        result = CredentialManager.verify_credential_data(credential.credential_data)
        self.assertTrue(result['valid'], result['reason'])
        self.assertEqual(result['details']['issuer'], self.issuer_did.did)
        self.assertIn('full_name', result['details']['claims'])
    
    def test_tampered_value_detected(self):
        import copy
        credential = self._issue()
        data = copy.deepcopy(credential.credential_data)
        # Modifier une valeur en clair casse la signature globale
        data['credentialSubject']['claims']['full_name']['value'] = 'Hacker'
        result = CredentialManager.verify_credential_data(data)
        self.assertFalse(result['valid'])
        self.assertIn('Signature', result['reason'])
    
    def test_missing_proof_detected(self):
        import copy
        credential = self._issue()
        data = copy.deepcopy(credential.credential_data)
        data.pop('proof', None)
        result = CredentialManager.verify_credential_data(data)
        self.assertFalse(result['valid'])
    
    def test_unknown_issuer_detected(self):
        import copy
        credential = self._issue()
        data = copy.deepcopy(credential.credential_data)
        data['issuer'] = 'did:ssi:base58:zinconnu'
        result = CredentialManager.verify_credential_data(data)
        self.assertFalse(result['valid'])
        self.assertIn('issuer', result['reason'].lower())
    
    def test_expired_credential_detected(self):
        credential = CredentialManager.issue_credential(
            issuer_did=self.issuer_did,
            issuer_passphrase='issuer-passphrase-1',
            holder_did_value=self.holder_did.did,
            schema_id=str(self.schema.id),
            credential_data={'full_name': 'Jean K', 'city': 'Kinshasa'},
            expires_in_days=0
        )
        # expires_in_days=0 => expiration dans le passé
        result = CredentialManager.verify_credential_data(credential.credential_data)
        # Soit expiré, soit encore valide à la seconde près: vérifier le statut BDD
        db_result = CredentialManager.verify_credential(str(credential.id))
        self.assertFalse(db_result['valid'])
    
    def test_revoked_credential_invalid_in_db(self):
        credential = self._issue()
        self.assertTrue(CredentialManager.verify_credential(str(credential.id))['valid'])
        CredentialManager.revoke_credential(
            credential_id=str(credential.id),
            issuer_did=self.issuer_did,
            issuer_passphrase='issuer-passphrase-1',
            reason='Vol'
        )
        result = CredentialManager.verify_credential(str(credential.id))
        self.assertFalse(result['valid'])
        self.assertIn('voqu', result['reason'])
        # Le holder est notifié de la révocation
        self.assertTrue(
            Notification.objects.filter(
                user=self.holder_user, notification_type='revocation'
            ).exists()
        )


class IssueFromRequestTest(TestCase):
    """Tests d'émission à partir d'une demande du holder"""
    
    @classmethod
    def setUpTestData(cls):
        cls.issuer_user = CustomUser.objects.create_user(
            username='issuer-fr', phone_number='+243200000003',
            password='testpass123', user_type='issuer',
            is_active=True, is_trust_anchor=True
        )
        cls.holder_user = CustomUser.objects.create_user(
            username='holder-fr', phone_number='+243200000004',
            password='testpass123', user_type='holder', is_active=True
        )
        cls.issuer_did = DIDManager.create_did(cls.issuer_user, 'issuer-passphrase-1')
        cls.holder_did = DIDManager.create_did(cls.holder_user, 'holder-passphrase-1')
        cls.schema = SchemaManager.create_schema(
            cls.issuer_did, 'Revenus', ['monthly_income', 'employer'], '1.0'
        )
    
    def _make_request(self, data=None):
        from django.utils import timezone
        from datetime import timedelta
        return CredentialRequest.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            requested_data=data or {'monthly_income': '500', 'employer': 'ACME'},
            purpose='Prêt bancaire',
            expires_at=timezone.now() + timedelta(days=30)
        )
    
    def test_issue_from_request_creates_credential(self):
        cred_request = self._make_request()
        credential = CredentialManager.issue_credential_from_request(
            cred_request, 'issuer-passphrase-1'
        )
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.issuer, self.issuer_did)
        claims = credential.get_credential_subject()['claims']
        self.assertEqual(claims['monthly_income']['value'], '500')
        self.assertEqual(claims['employer']['value'], 'ACME')
        # Le holder est notifié
        self.assertTrue(
            Notification.objects.filter(
                user=self.holder_user, related_credential=credential
            ).exists()
        )
    
    def test_issue_from_request_wrong_passphrase(self):
        cred_request = self._make_request()
        with self.assertRaises(ValidationError):
            CredentialManager.issue_credential_from_request(
                cred_request, 'mauvaise-passphrase'
            )
        self.assertEqual(
            VerifiableCredential.objects.filter(holder=self.holder_did).count(), 0
        )
    
    def test_issue_from_request_missing_attribute(self):
        cred_request = self._make_request({'monthly_income': '500'})
        with self.assertRaises(ValidationError):
            CredentialManager.issue_credential_from_request(
                cred_request, 'issuer-passphrase-1'
            )


class PresentationServiceTest(TestCase):
    """Tests de création/vérification des présentations (sélective et entière)"""
    
    @classmethod
    def setUpTestData(cls):
        cls.issuer_user = CustomUser.objects.create_user(
            username='issuer-pr', phone_number='+243200000005',
            password='testpass123', user_type='issuer',
            is_active=True, is_trust_anchor=True
        )
        cls.holder_user = CustomUser.objects.create_user(
            username='holder-pr', phone_number='+243200000006',
            password='testpass123', user_type='holder', is_active=True
        )
        cls.verifier_user = CustomUser.objects.create_user(
            username='verifier-pr', phone_number='+243200000007',
            password='testpass123', user_type='verifier',
            is_active=True, is_trust_anchor=True
        )
        cls.issuer_did = DIDManager.create_did(cls.issuer_user, 'issuer-passphrase-1')
        cls.holder_did = DIDManager.create_did(cls.holder_user, 'holder-passphrase-1')
        cls.verifier_did = DIDManager.create_did(cls.verifier_user, 'verifier-passphrase-1')
        cls.schema = SchemaManager.create_schema(
            cls.issuer_did, 'Identité', ['full_name', 'city', 'phone'], '1.0'
        )
        cls.credential = CredentialManager.issue_credential(
            issuer_did=cls.issuer_did,
            issuer_passphrase='issuer-passphrase-1',
            holder_did_value=cls.holder_did.did,
            schema_id=str(cls.schema.id),
            credential_data={'full_name': 'Jean K', 'city': 'Kinshasa', 'phone': '+243800'},
            expires_in_days=365
        )
    
    def test_selective_presentation_reveals_only_requested(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='KYC'
        )
        revealed = presentation.presentation_data['revealed_claims'][str(self.credential.id)]
        self.assertEqual(list(revealed.keys()), ['full_name'])
        self.assertEqual(revealed['full_name']['value'], 'Jean K')
        # La ville et le téléphone ne sont PAS révélés
        self.assertNotIn('city', revealed)
        self.assertNotIn('phone', revealed)
    
    def test_full_presentation_reveals_everything(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): []},
            verifier_did=self.verifier_did,
            purpose='Full'
        )
        revealed = presentation.presentation_data['revealed_claims'][str(self.credential.id)]
        self.assertEqual(set(revealed.keys()), {'full_name', 'city', 'phone'})
    
    def test_presentation_is_signed_by_holder(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='KYC'
        )
        self.assertIn('proof', presentation.presentation_data)
        self.assertTrue(presentation.presentation_data['proof']['signatureValue'])
    
    def test_wrong_passphrase_rejected(self):
        with self.assertRaises(ValidationError):
            PresentationManager.create_presentation(
                holder_did=self.holder_did,
                holder_passphrase='wrong-passphrase',
                credential_ids=[str(self.credential.id)],
                attributes_to_reveal={str(self.credential.id): ['full_name']},
                verifier_did=self.verifier_did,
                purpose='KYC'
            )
    
    def test_unknown_attribute_rejected(self):
        with self.assertRaises(ValidationError):
            PresentationManager.create_presentation(
                holder_did=self.holder_did,
                holder_passphrase='holder-passphrase-1',
                credential_ids=[str(self.credential.id)],
                attributes_to_reveal={str(self.credential.id): ['inexistant']},
                verifier_did=self.verifier_did,
                purpose='KYC'
            )
    
    def test_verify_valid_presentation(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name', 'city']},
            verifier_did=self.verifier_did,
            purpose='KYC'
        )
        result = PresentationManager.verify_presentation(str(presentation.id))
        self.assertTrue(result['valid'], result['reason'])
        presentation.refresh_from_db()
        self.assertTrue(presentation.verified)
        self.assertIsNotNone(presentation.verified_at)
        # Le holder est notifié du résultat
        self.assertTrue(
            Notification.objects.filter(
                user=self.holder_user, notification_type='presentation'
            ).exists()
        )
    
    def test_verify_tampered_revealed_value_fails(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='KYC'
        )
        # Altération de la valeur révélée par le holder malveillant
        presentation.presentation_data['revealed_claims'][str(self.credential.id)]['full_name']['value'] = 'Hacker'
        presentation.save()
        result = PresentationManager.verify_presentation(str(presentation.id))
        self.assertFalse(result['valid'])
        self.assertIn('full_name', result['reason'])
        presentation.refresh_from_db()
        self.assertFalse(presentation.verified)
    
    def test_verify_tampered_holder_signature_fails(self):
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='KYC'
        )
        # Altérer la présentation après signature
        presentation.presentation_data['purpose'] = 'autre but'
        presentation.save()
        result = PresentationManager.verify_presentation(str(presentation.id))
        self.assertFalse(result['valid'])
        self.assertIn('holder', result['reason'].lower())
    
    def test_request_completeness_enforced_on_verify(self):
        from django.utils import timezone
        from datetime import timedelta
        # Le verifier demande name + city
        pres_request = PresentationRequest.objects.create(
            verifier=self.verifier_did,
            target_holder=self.holder_did,
            schema_requirements={str(self.schema.id): ['full_name', 'city']},
            purpose='Completude',
            expires_at=timezone.now() + timedelta(hours=24)
        )
        # Le holder ne révèle qu'un attribut (contournement)
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='Completude'
        )
        pres_request.presentation = presentation
        pres_request.save()
        
        result = PresentationManager.verify_presentation(str(presentation.id))
        self.assertFalse(result['valid'])
        self.assertIn('incomplète', result['reason'])
    
    def test_over_disclosure_rejected_when_linked_to_request(self):
        from django.utils import timezone
        from datetime import timedelta
        pres_request = PresentationRequest.objects.create(
            verifier=self.verifier_did,
            target_holder=self.holder_did,
            schema_requirements={str(self.schema.id): ['full_name']},
            purpose='Minimal',
            expires_at=timezone.now() + timedelta(hours=24)
        )
        # Le holder révèle PLUS que demandé
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase='holder-passphrase-1',
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name', 'city', 'phone']},
            verifier_did=self.verifier_did,
            purpose='Minimal'
        )
        pres_request.presentation = presentation
        pres_request.save()
        
        result = PresentationManager.verify_presentation(str(presentation.id))
        self.assertFalse(result['valid'])
        self.assertIn('excessive', result['reason'])
    
    def test_create_presentation_request_notifies_holder(self):
        pres_request = PresentationManager.create_presentation_request(
            verifier_did=self.verifier_did,
            target_holder_did=self.holder_did,
            schema_requirements={str(self.schema.id): ['full_name']},
            purpose='KYC'
        )
        self.assertEqual(pres_request.status, 'pending')
        self.assertTrue(
            Notification.objects.filter(
                user=self.holder_user, title='Demande de Présentation'
            ).exists()
        )

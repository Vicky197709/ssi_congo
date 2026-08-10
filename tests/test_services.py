"""
Tests for SSI services
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from apps.ssi.models import DID, Schema, VerifiableCredential
from apps.ssi.services import DIDManager, SchemaManager, CredentialManager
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

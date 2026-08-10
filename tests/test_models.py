"""
Tests for SSI models
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from apps.ssi.models import DID, Schema, VerifiableCredential, SelectivePresentation, AuditLog
from apps.ssi.crypto import SSICrypto

CustomUser = get_user_model()


class DIDModelTest(TestCase):
    """Tests pour le modèle DID"""
    
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            username='testuser',
            phone_number='+243123456789',
            user_type='holder',
            password='testpass123'
        )
    
    def test_did_creation(self):
        """Test la création d'un DID"""
        private, public = SSICrypto.generate_key_pair()
        passphrase = "testpassphrase123"
        encrypted = SSICrypto.encrypt_private_key(private, passphrase)
        
        did_value = SSICrypto.generate_did_from_public_key(public)
        did_document = SSICrypto.create_did_document(did_value, public)
        
        did = DID.objects.create(
            did=did_value,
            did_document=did_document,
            public_key=public,
            private_key_encrypted=encrypted,
            user=self.user
        )
        
        self.assertEqual(did.did, did_value)
        self.assertEqual(did.user, self.user)
        self.assertTrue(did.is_active)
    
    def test_did_unique_constraint(self):
        """Test que le DID est unique"""
        private, public = SSICrypto.generate_key_pair()
        did_value = SSICrypto.generate_did_from_public_key(public)
        
        DID.objects.create(
            did=did_value,
            did_document={},
            public_key=public,
            private_key_encrypted="encrypted",
            user=self.user
        )
        
        # Tenter de créer un DID dupliqué
        with self.assertRaises(Exception):
            DID.objects.create(
                did=did_value,
                did_document={},
                public_key=public,
                private_key_encrypted="encrypted",
                user=self.user
            )


class SchemaModelTest(TestCase):
    """Tests pour le modèle Schema"""
    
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
    
    def test_schema_creation(self):
        """Test la création d'un schéma"""
        schema = Schema.objects.create(
            name="IdentityCredential",
            version="1.0",
            attributes=["name", "date_of_birth", "address"],
            issuer=self.did
        )
        
        self.assertEqual(schema.name, "IdentityCredential")
        self.assertEqual(schema.version, "1.0")
        self.assertEqual(len(schema.attributes), 3)
        self.assertEqual(schema.issuer, self.did)
    
    def test_schema_unique_constraint(self):
        """Test l'unicité nom + version"""
        Schema.objects.create(
            name="TestSchema",
            version="1.0",
            attributes=["attr1"],
            issuer=self.did
        )
        
        # Tenter de créer un schéma dupliqué
        with self.assertRaises(Exception):
            Schema.objects.create(
                name="TestSchema",
                version="1.0",
                attributes=["attr1"],
                issuer=self.did
            )


class VerifiableCredentialModelTest(TestCase):
    """Tests pour le modèle VerifiableCredential"""
    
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
            private_key_encrypted="encrypted",
            user=self.holder
        )
        
        private_issuer, public_issuer = SSICrypto.generate_key_pair()
        self.issuer_did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public_issuer),
            did_document={},
            public_key=public_issuer,
            private_key_encrypted="encrypted",
            user=self.issuer
        )
        
        self.schema = Schema.objects.create(
            name="TestCredential",
            version="1.0",
            attributes=["name", "age"],
            issuer=self.issuer_did
        )
    
    def test_credential_creation(self):
        """Test la création d'un credential"""
        credential = VerifiableCredential.objects.create(
            credential_data={
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "credentialSubject": {
                    "id": self.holder_did.did,
                    "claims": {"name": {"hash": "abc123"}, "age": {"hash": "def456"}}
                }
            },
            schema=self.schema,
            issuer=self.issuer_did,
            holder=self.holder_did,
            expires_at="2025-12-31"
        )
        
        self.assertEqual(credential.schema, self.schema)
        self.assertEqual(credential.issuer, self.issuer_did)
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.status, 'active')


class AuditLogModelTest(TestCase):
    """Tests pour le modèle AuditLog"""
    
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            username='testuser',
            phone_number='+243123456789',
            user_type='holder',
            password='testpass123'
        )
    
    def test_audit_log_creation(self):
        """Test la création d'un log d'audit"""
        log = AuditLog.log(
            user=self.user,
            action='CREATE_DID',
            details='Test log entry'
        )
        
        self.assertEqual(log.user, self.user)
        self.assertEqual(log.action, 'CREATE_DID')
        self.assertEqual(log.details, 'Test log entry')
        self.assertIsNotNone(log.timestamp)

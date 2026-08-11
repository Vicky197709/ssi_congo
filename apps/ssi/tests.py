"""
Unit tests for SSI app - Complete system flow tests
"""
from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.urls import reverse
from .models import DID, VerifiableCredential, SelectivePresentation, Schema, PresentationRequest
from .services import DIDManager, SchemaManager, CredentialManager
from .crypto import SSICrypto
import json

CustomUser = get_user_model()


class DIDTests(TestCase):
    """Tests for DID management"""
    
    def setUp(self):
        """Set up test user"""
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
    
    def test_create_did(self):
        """Test DID creation"""
        did = DID.objects.create(
            user=self.user,
            did='did:example:123456789abcdefghi',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.assertEqual(did.user, self.user)
        self.assertTrue(did.is_active)
    
    def test_did_string_representation(self):
        """Test DID string representation"""
        did = DID.objects.create(
            user=self.user,
            did='did:example:123456789abcdefghi',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.assertIn('did:example', str(did))


class VerifiableCredentialTests(TestCase):
    """Tests for Verifiable Credentials"""
    
    def setUp(self):
        """Set up test user and DID"""
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
        self.issuer_user = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243987654321',
            password='issuerpass123',
            user_type='issuer',
            is_trust_anchor=True
        )
        self.holder_did = DID.objects.create(
            user=self.user,
            did='did:example:holder123',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.issuer_did = DID.objects.create(
            user=self.issuer_user,
            did='did:example:issuer123',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.schema = Schema.objects.create(
            issuer=self.issuer_did,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
    
    def test_create_credential(self):
        """Test credential creation"""
        credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']}
        )
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.issuer, self.issuer_did)
        self.assertEqual(credential.status, 'active')
    
    def test_revoke_credential(self):
        """Test credential revocation"""
        credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']}
        )
        credential.status = 'revoked'
        credential.save()
        self.assertEqual(credential.status, 'revoked')


class SelectivePresentationTests(TestCase):
    """Tests for Selective Presentations"""
    
    def setUp(self):
        """Set up test users and credentials"""
        self.holder_user = CustomUser.objects.create_user(
            username='holder',
            email='holder@example.com',
            phone_number='+243123456789',
            password='holderpass123',
            user_type='holder'
        )
        self.verifier_user = CustomUser.objects.create_user(
            username='verifier',
            email='verifier@example.com',
            phone_number='+243987654321',
            password='verifierpass123',
            user_type='verifier',
            is_trust_anchor=True
        )
        self.issuer_user = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243555555555',
            password='issuerpass123',
            user_type='issuer',
            is_trust_anchor=True
        )
        self.holder_did = DID.objects.create(
            user=self.holder_user,
            did='did:example:holder456',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.verifier_did = DID.objects.create(
            user=self.verifier_user,
            did='did:example:verifier456',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.issuer_did = DID.objects.create(
            user=self.issuer_user,
            did='did:example:issuer456',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        self.schema = Schema.objects.create(
            issuer=self.issuer_did,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        self.credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']}
        )
    
    def test_create_presentation(self):
        """Test presentation creation"""
        presentation = SelectivePresentation.objects.create(
            holder=self.holder_did,
            verifier=self.verifier_did,
            credential=self.credential,
            disclosed_fields=['name', 'age']
        )
        self.assertEqual(presentation.holder, self.holder_did)
        self.assertEqual(presentation.verifier, self.verifier_did)
        self.assertTrue(presentation.is_valid)


class SystemFlowTests(TestCase):
    """Complete system flow integration tests"""
    
    def setUp(self):
        """Set up test client and users"""
        self.client = Client()
        
        # Create admin user
        self.admin = CustomUser.objects.create_superuser(
            username='admin',
            email='admin@example.com',
            password='adminpass123'
        )
        
        # Create holder user
        self.holder = CustomUser.objects.create_user(
            username='holder',
            email='holder@example.com',
            phone_number='+243123456789',
            password='holderpass123',
            user_type='holder'
        )
        
        # Create issuer user
        self.issuer = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243987654321',
            password='issuerpass123',
            user_type='issuer'
        )
        
        # Create verifier user
        self.verifier = CustomUser.objects.create_user(
            username='verifier',
            email='verifier@example.com',
            phone_number='+243555555555',
            password='verifierpass123',
            user_type='verifier'
        )
    
    def test_1_account_registration(self):
        """Test 1: Account registration flow"""
        response = self.client.post(reverse('accounts:register'), {
            'username': 'newuser',
            'phone_number': '+243999999999',
            'password1': 'newpass123',
            'password2': 'newpass123',
            'user_type': 'holder'
        })
        self.assertEqual(response.status_code, 302)  # Redirect after registration
        self.assertTrue(CustomUser.objects.filter(username='newuser').exists())
    
    def test_2_login_with_otp(self):
        """Test 2: Login with OTP flow"""
        # Login with phone number
        response = self.client.post(reverse('accounts:login'), {
            'phone_number': '+243123456789'
        })
        self.assertEqual(response.status_code, 200)
        
        # Verify OTP (in dev mode, OTP is printed to terminal)
        # For testing, we'll simulate OTP validation
        response = self.client.post(reverse('accounts:verify_otp'), {
            'otp': '123456'  # Mock OTP
        })
        # In dev mode, this should work
        self.assertIn(response.status_code, [200, 302])
    
    def test_3_create_did_holder(self):
        """Test 3: DID creation for Holder"""
        self.client.force_login(self.holder)
        
        response = self.client.post(reverse('ssi:create_did'), {
            'passphrase': 'testpassphrase123456',
            'passphrase_confirm': 'testpassphrase123456',
            'service_endpoint': 'https://example.com/did'
        })
        self.assertEqual(response.status_code, 302)  # Redirect after creation
        self.assertTrue(DID.objects.filter(user=self.holder).exists())
    
    def test_4_create_did_issuer(self):
        """Test 4: DID creation for Issuer"""
        self.client.force_login(self.issuer)
        
        response = self.client.post(reverse('ssi:create_did'), {
            'passphrase': 'issuerpassphrase123',
            'passphrase_confirm': 'issuerpassphrase123',
            'service_endpoint': 'https://example.com/did'
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(DID.objects.filter(user=self.issuer).exists())
    
    def test_5_create_did_verifier(self):
        """Test 5: DID creation for Verifier"""
        self.client.force_login(self.verifier)
        
        response = self.client.post(reverse('ssi:create_did'), {
            'passphrase': 'verifierpassphrase123',
            'passphrase_confirm': 'verifierpassphrase123',
            'service_endpoint': 'https://example.com/did'
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(DID.objects.filter(user=self.verifier).exists())
    
    def test_6_create_schema_issuer(self):
        """Test 6: Schema creation by Issuer"""
        self.client.force_login(self.issuer)
        
        # First create DID for issuer
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer123',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        response = self.client.post(reverse('ssi:create_schema'), {
            'name': 'Identity Schema',
            'version': '1.0',
            'attributes': json.dumps([
                {'name': 'full_name', 'type': 'string', 'required': True},
                {'name': 'date_of_birth', 'type': 'date', 'required': True},
                {'name': 'nationality', 'type': 'string', 'required': False}
            ])
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Schema.objects.filter(name='Identity Schema').exists())
    
    def test_7_issue_credential_issuer(self):
        """Test 7: Credential issuance by Issuer"""
        self.client.force_login(self.issuer)
        
        # Create DID for issuer and holder
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer456',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder789',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        # Create schema
        schema = Schema.objects.create(
            issuer=self.issuer,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        
        response = self.client.post(reverse('ssi:issue_credential'), {
            'schema_id': schema.id,
            'holder_did': holder_did.did,
            'credential_data': json.dumps({'name': 'Test Holder'})
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(VerifiableCredential.objects.filter(holder=self.holder).exists())
    
    def test_8_receive_credential_holder(self):
        """Test 8: Credential reception by Holder"""
        self.client.force_login(self.holder)
        
        # Create a credential for the holder
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer999',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder888',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        schema = Schema.objects.create(
            issuer=self.issuer,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder,
            issuer=self.issuer,
            did=holder_did,
            schema=schema,
            credential_type='identity',
            credential_data={'name': 'Test Holder'}
        )
        
        # View credentials
        response = self.client.get(reverse('ssi:wallet'))
        self.assertEqual(response.status_code, 200)
    
    def test_9_request_presentation_verifier(self):
        """Test 9: Presentation request by Verifier"""
        self.client.force_login(self.verifier)
        
        # Create DID for verifier
        verifier_did = DID.objects.create(
            user=self.verifier,
            did='did:example:verifier888',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        # Request presentation
        response = self.client.post(reverse('ssi:request_presentation'), {
            'credential_type': 'identity',
            'required_fields': json.dumps(['name', 'age'])
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(PresentationRequest.objects.filter(verifier=self.verifier).exists())
    
    def test_10_present_credential_holder(self):
        """Test 10: Credential presentation by Holder"""
        self.client.force_login(self.holder)
        
        # Create credential
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer777',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder666',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        schema = Schema.objects.create(
            issuer=self.issuer,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder,
            issuer=self.issuer,
            did=holder_did,
            schema=schema,
            credential_type='identity',
            credential_data={'name': 'Test Holder'}
        )
        
        # Present credential
        response = self.client.post(reverse('ssi:present_credential'), {
            'credential_id': credential.id,
            'disclosed_fields': json.dumps(['name'])
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(SelectivePresentation.objects.filter(holder=self.holder).exists())
    
    def test_11_verify_presentation_verifier(self):
        """Test 11: Presentation verification by Verifier"""
        self.client.force_login(self.verifier)
        
        # Create presentation
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer555',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder444',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        verifier_did = DID.objects.create(
            user=self.verifier,
            did='did:example:verifier333',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        schema = Schema.objects.create(
            issuer=self.issuer,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder,
            issuer=self.issuer,
            did=holder_did,
            schema=schema,
            credential_type='identity',
            credential_data={'name': 'Test Holder'}
        )
        
        presentation = SelectivePresentation.objects.create(
            holder=self.holder,
            verifier=self.verifier,
            credential=credential,
            disclosed_fields=['name']
        )
        
        # Verify presentation
        response = self.client.post(reverse('ssi:verify_presentation', args=[presentation.id]))
        self.assertEqual(response.status_code, 200)
    
    def test_12_validate_issuer_trust_anchor_admin(self):
        """Test 12: Issuer validation as Trust Anchor by Admin"""
        self.client.force_login(self.admin)
        
        response = self.client.post(reverse('admin_dashboard:validate_issuer'), {
            'action': 'validate_issuer',
            'user_id': self.issuer.id
        })
        self.assertEqual(response.status_code, 302)
        
        # Refresh from DB
        self.issuer.refresh_from_db()
        self.assertTrue(self.issuer.is_trust_anchor)
    
    def test_13_revoke_credential_issuer(self):
        """Test 13: Credential revocation by Issuer"""
        self.client.force_login(self.issuer)
        
        # Create credential
        issuer_did = DID.objects.create(
            user=self.issuer,
            did='did:example:issuer222',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder111',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        schema = Schema.objects.create(
            issuer=self.issuer,
            name='Test Schema',
            version='1.0',
            attributes=[{'name': 'name', 'type': 'string'}]
        )
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder,
            issuer=self.issuer,
            did=holder_did,
            schema=schema,
            credential_type='identity',
            credential_data={'name': 'Test Holder'}
        )
        
        # Revoke credential
        response = self.client.post(reverse('ssi:revoke_credential'), {
            'credential_id': credential.id
        })
        self.assertEqual(response.status_code, 302)
        
        # Refresh from DB
        credential.refresh_from_db()
        self.assertEqual(credential.status, 'revoked')
    
    def test_14_generate_qrcode_did(self):
        """Test 14: QR code generation for DID"""
        self.client.force_login(self.holder)
        
        # Create DID
        holder_did = DID.objects.create(
            user=self.holder,
            did='did:example:holder000',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='public_key_pem',
            private_key_encrypted='encrypted_key'
        )
        
        # Generate QR code
        response = self.client.get(reverse('ssi:generate_qrcode'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'image/png')


class CryptoTests(TestCase):
    """Tests for cryptographic operations"""
    
    def test_rsa_key_generation(self):
        """Test RSA key generation"""
        public_key, private_key = SSICrypto.generate_key_pair()
        self.assertIsNotNone(public_key)
        self.assertIsNotNone(private_key)
        self.assertIn('BEGIN PUBLIC KEY', public_key)
        self.assertIn('BEGIN PRIVATE KEY', private_key)
    
    def test_aes_encryption_decryption(self):
        """Test AES encryption/decryption"""
        plaintext = "test secret data"
        passphrase = "testpassphrase123"
        
        encrypted = SSICrypto.encrypt_private_key(plaintext, passphrase)
        decrypted = SSICrypto.decrypt_private_key(encrypted, passphrase)
        
        self.assertEqual(plaintext, decrypted)
    
    def test_jwt_signing_verification(self):
        """Test JWT signing and verification"""
        payload = {"test": "data"}
        passphrase = "testpassphrase123"
        
        public_key, private_key = SSICrypto.generate_key_pair()
        token = SSICrypto.create_jwt(payload, private_key)
        verified = SSICrypto.verify_jwt(token, public_key)
        
        self.assertTrue(verified)


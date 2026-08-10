"""
Unit tests for SSI app
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from .models import DID, VerifiableCredential, SelectivePresentation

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
            did_method='example',
            verification_method='key-1'
        )
        self.assertEqual(did.user, self.user)
        self.assertTrue(did.is_active)
    
    def test_did_string_representation(self):
        """Test DID string representation"""
        did = DID.objects.create(
            user=self.user,
            did='did:example:123456789abcdefghi',
            did_method='example',
            verification_method='key-1'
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
        self.issuer = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243987654321',
            password='issuerpass123',
            user_type='issuer',
            is_trust_anchor=True
        )
        self.did = DID.objects.create(
            user=self.user,
            did='did:example:123456789abcdefghi',
            did_method='example',
            verification_method='key-1'
        )
    
    def test_create_credential(self):
        """Test credential creation"""
        credential = VerifiableCredential.objects.create(
            holder=self.user,
            issuer=self.issuer,
            did=self.did,
            credential_type='identity',
            credential_data={'name': 'Test User', 'age': 25}
        )
        self.assertEqual(credential.holder, self.user)
        self.assertEqual(credential.issuer, self.issuer)
        self.assertEqual(credential.status, 'active')
    
    def test_revoke_credential(self):
        """Test credential revocation"""
        credential = VerifiableCredential.objects.create(
            holder=self.user,
            issuer=self.issuer,
            did=self.did,
            credential_type='identity',
            credential_data={'name': 'Test User', 'age': 25}
        )
        credential.status = 'revoked'
        credential.save()
        self.assertEqual(credential.status, 'revoked')


class SelectivePresentationTests(TestCase):
    """Tests for Selective Presentations"""
    
    def setUp(self):
        """Set up test users and credentials"""
        self.holder = CustomUser.objects.create_user(
            username='holder',
            email='holder@example.com',
            phone_number='+243123456789',
            password='holderpass123',
            user_type='holder'
        )
        self.verifier = CustomUser.objects.create_user(
            username='verifier',
            email='verifier@example.com',
            phone_number='+243987654321',
            password='verifierpass123',
            user_type='verifier',
            is_trust_anchor=True
        )
        self.issuer = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243555555555',
            password='issuerpass123',
            user_type='issuer',
            is_trust_anchor=True
        )
        self.did = DID.objects.create(
            user=self.holder,
            did='did:example:123456789abcdefghi',
            did_method='example',
            verification_method='key-1'
        )
        self.credential = VerifiableCredential.objects.create(
            holder=self.holder,
            issuer=self.issuer,
            did=self.did,
            credential_type='identity',
            credential_data={'name': 'Test User', 'age': 25}
        )
    
    def test_create_presentation(self):
        """Test presentation creation"""
        presentation = SelectivePresentation.objects.create(
            holder=self.holder,
            verifier=self.verifier,
            credential=self.credential,
            disclosed_fields=['name', 'age']
        )
        self.assertEqual(presentation.holder, self.holder)
        self.assertEqual(presentation.verifier, self.verifier)
        self.assertTrue(presentation.is_valid)

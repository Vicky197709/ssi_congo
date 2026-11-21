"""
Unit tests for SSI app - Simplified and focused on models and services
"""
from unittest.mock import patch
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone
from datetime import timedelta
from .models import DID, VerifiableCredential, SelectivePresentation, Schema, PresentationRequest
from .services import DIDManager, SchemaManager, CredentialManager, PresentationManager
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
        from django.utils import timezone
        from datetime import timedelta
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']},
            expires_at=timezone.now() + timedelta(days=365)
        )
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.issuer, self.issuer_did)
        self.assertEqual(credential.status, 'active')
    
    def test_revoke_credential(self):
        """Test credential revocation"""
        from django.utils import timezone
        from datetime import timedelta
        
        credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']},
            expires_at=timezone.now() + timedelta(days=365)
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
        from django.utils import timezone
        from datetime import timedelta
        self.credential = VerifiableCredential.objects.create(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            credential_data={'@context': ['https://www.w3.org/ns/vc/v1'], 'type': ['VerifiableCredential']},
            expires_at=timezone.now() + timedelta(days=365)
        )
    
    def test_create_presentation(self):
        """Test presentation creation"""
        presentation = SelectivePresentation.objects.create(
            holder=self.holder_did,
            verifier=self.verifier_did,
            presentation_data={'test': 'data'}
        )
        presentation.credentials.add(self.credential)
        self.assertEqual(presentation.holder, self.holder_did)
        self.assertEqual(presentation.verifier, self.verifier_did)


class CryptoTests(TestCase):
    """Tests for cryptographic operations"""
    
    def test_rsa_key_generation(self):
        """Test RSA key generation"""
        private_key, public_key = SSICrypto.generate_key_pair()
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
        private_key, public_key = SSICrypto.generate_key_pair()
        payload = {'sub': 'test', 'name': 'John Doe'}

        token = SSICrypto.sign_jwt(private_key, payload)
        self.assertIsNotNone(token)

        decoded = SSICrypto.verify_jwt(public_key, token)
        self.assertEqual(decoded['sub'], 'test')
        self.assertEqual(decoded['name'], 'John Doe')

        # Une autre clé publique ne doit pas valider la signature
        _other_private, other_public = SSICrypto.generate_key_pair()
        self.assertIsNone(SSICrypto.verify_jwt(other_public, token))


class PresentationRequestResponseTests(TestCase):
    """Holder responding to a presentation request: auto-selection of credentials."""

    def setUp(self):
        self.holder_user = CustomUser.objects.create_user(
            username='holder_resp', email='holder_resp@example.com',
            phone_number='+243111111111', password='holderpass123',
            user_type='holder', is_active=True
        )
        self.verifier_user = CustomUser.objects.create_user(
            username='verifier_resp', email='verifier_resp@example.com',
            phone_number='+243222222222', password='verifierpass123',
            user_type='verifier', is_trust_anchor=True, is_active=True
        )
        self.issuer_user = CustomUser.objects.create_user(
            username='issuer_resp', email='issuer_resp@example.com',
            phone_number='+243333333333', password='issuerpass123',
            user_type='issuer', is_trust_anchor=True, is_active=True
        )
        self.holder_did = DID.objects.create(
            user=self.holder_user, did='did:example:holder_resp',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='pk', private_key_encrypted='enc'
        )
        self.verifier_did = DID.objects.create(
            user=self.verifier_user, did='did:example:verifier_resp',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='pk', private_key_encrypted='enc'
        )
        self.issuer_did = DID.objects.create(
            user=self.issuer_user, did='did:example:issuer_resp',
            did_document={'@context': ['https://www.w3.org/ns/did/v1']},
            public_key='pk', private_key_encrypted='enc'
        )
        self.schema = Schema.objects.create(
            issuer=self.issuer_did, name='Identité', version='1.0',
            attributes=[{'name': 'full_name', 'type': 'string'},
                        {'name': 'email', 'type': 'string'}]
        )
        self.credential = VerifiableCredential.objects.create(
            holder=self.holder_did, issuer=self.issuer_did, schema=self.schema,
            credential_data={
                'credentialSubject': {
                    'id': self.holder_did.did,
                    'claims': {
                        'full_name': {'value': 'Test Holder'},
                        'email': {'value': 'test@example.com'},
                    }
                }
            },
            expires_at=timezone.now() + timedelta(days=365),
            status='active'
        )
        self.pres_request = PresentationRequest.objects.create(
            verifier=self.verifier_did,
            target_holder=self.holder_did,
            schema_requirements={str(self.schema.id): ['full_name', 'email']},
            purpose='Vérification identité',
            expires_at=timezone.now() + timedelta(hours=24),
        )
        self.client.force_login(self.holder_user)
        session = self.client.session
        session['wallet_unlocked'] = True
        session['wallet_passphrase'] = 'dummy-passphrase'
        session.save()

    def test_get_preselects_matching_credential(self):
        """La page coche automatiquement le credential correspondant à la demande."""
        url = reverse('ssi:respond_presentation_request', args=[self.pres_request.id])
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200, resp.headers.get('Location'))
        html = resp.content.decode()
        # Le credential est présélectionné côté serveur (attribut checked rendu).
        marker = f'id="cred_{self.credential.id}"'
        self.assertIn(marker, html)
        idx = html.index(marker)
        start = html.rfind('<input', 0, idx)
        end = html.index('>', idx)
        self.assertIn('checked', html[start:end])
        # Les attributs demandés sont pré-cochés.
        self.assertIn('Sélectionné automatiquement', html)

    @patch('apps.ssi.views.PresentationManager.create_presentation')
    def test_accept_without_explicit_selection_autoselects(self, mock_create):
        """Un POST sans credential explicite est complété automatiquement côté serveur."""
        mock_create.return_value = SelectivePresentation.objects.create(
            holder=self.holder_did, verifier=self.verifier_did,
            presentation_data={'test': 'data'}
        )
        url = reverse('ssi:accept_presentation_request', args=[self.pres_request.id])
        resp = self.client.post(url, {})
        self.pres_request.refresh_from_db()
        self.assertEqual(self.pres_request.status, 'accepted')
        self.assertRedirects(resp, reverse('ssi:presentation_requests'))
        mock_create.assert_called_once()
        self.assertEqual(
            mock_create.call_args.kwargs['credential_ids'],
            [str(self.credential.id)]
        )

    @patch('apps.ssi.views.PresentationManager.create_presentation')
    def test_accept_htmx_returns_hx_redirect(self, mock_create):
        """En mode HTMX, la réponse est un en-tête HX-Redirect."""
        mock_create.return_value = SelectivePresentation.objects.create(
            holder=self.holder_did, verifier=self.verifier_did,
            presentation_data={'test': 'data'}
        )
        url = reverse('ssi:accept_presentation_request', args=[self.pres_request.id])
        resp = self.client.post(url, {}, HTTP_HX_REQUEST='true')
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp['HX-Redirect'], reverse('ssi:presentation_requests'))

    def test_accept_reports_missing_credentials_as_htmx_fragment(self):
        """Sans credential correspondant, un fragment d'erreur est renvoyé (HTMX)."""
        self.credential.status = 'revoked'
        self.credential.save()
        url = reverse('ssi:accept_presentation_request', args=[self.pres_request.id])
        resp = self.client.post(url, {}, HTTP_HX_REQUEST='true')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('alert-danger', resp.content.decode())


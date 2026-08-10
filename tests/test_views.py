"""
Tests for SSI views
"""
from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.urls import reverse
from apps.ssi.models import DID, Schema
from apps.ssi.crypto import SSICrypto

CustomUser = get_user_model()


class HolderViewsTest(TestCase):
    """Tests pour les vues Holder"""
    
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='holder',
            phone_number='+243111111111',
            user_type='holder',
            password='testpass123',
            is_active=True
        )
    
    def test_holder_dashboard_requires_login(self):
        """Test que le dashboard holder nécessite une connexion"""
        response = self.client.get(reverse('ssi:holder_dashboard'))
        self.assertEqual(response.status_code, 302)  # Redirect to login
    
    def test_holder_dashboard_authenticated(self):
        """Test le dashboard holder avec utilisateur connecté"""
        self.client.login(username='holder', password='testpass123')
        response = self.client.get(reverse('ssi:holder_dashboard'))
        self.assertEqual(response.status_code, 200)
    
    def test_create_did_get(self):
        """Test la page de création de DID (GET)"""
        self.client.login(username='holder', password='testpass123')
        response = self.client.get(reverse('ssi:create_did'))
        self.assertEqual(response.status_code, 200)
    
    def test_create_did_post(self):
        """Test la création de DID (POST)"""
        self.client.login(username='holder', password='testpass123')
        response = self.client.post(reverse('ssi:create_did'), {
            'passphrase': 'testpassphrase123',
            'passphrase_confirm': 'testpassphrase123',
            'service_endpoint': ''
        })
        self.assertEqual(response.status_code, 302)  # Redirect after success
        
        # Vérifier que le DID a été créé
        self.assertTrue(hasattr(self.user, 'did'))


class IssuerViewsTest(TestCase):
    """Tests pour les vues Issuer"""
    
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='issuer',
            phone_number='+243222222222',
            user_type='issuer',
            password='testpass123',
            is_active=True,
            is_trust_anchor=True
        )
        
        # Créer un DID pour l'issuer
        private, public = SSICrypto.generate_key_pair()
        self.did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public),
            did_document={},
            public_key=public,
            private_key_encrypted=SSICrypto.encrypt_private_key(private, "issuerpass"),
            user=self.user
        )
    
    def test_issuer_dashboard_requires_trust_anchor(self):
        """Test que le dashboard issuer nécessite le statut trust anchor"""
        self.user.is_trust_anchor = False
        self.user.save()
        
        self.client.login(username='issuer', password='testpass123')
        response = self.client.get(reverse('ssi:issuer_dashboard'))
        self.assertEqual(response.status_code, 302)  # Redirect
    
    def test_issuer_dashboard_authenticated(self):
        """Test le dashboard issuer avec utilisateur validé"""
        self.client.login(username='issuer', password='testpass123')
        response = self.client.get(reverse('ssi:issuer_dashboard'))
        self.assertEqual(response.status_code, 200)
    
    def test_create_schema_get(self):
        """Test la page de création de schéma (GET)"""
        self.client.login(username='issuer', password='testpass123')
        response = self.client.get(reverse('ssi:create_schema'))
        self.assertEqual(response.status_code, 200)
    
    def test_create_schema_post(self):
        """Test la création de schéma (POST)"""
        self.client.login(username='issuer', password='testpass123')
        response = self.client.post(reverse('ssi:create_schema'), {
            'name': 'TestSchema',
            'version': '1.0',
            'description': 'Test description',
            'attributes': 'name,age,address'
        })
        self.assertEqual(response.status_code, 302)  # Redirect after success
        
        # Vérifier que le schéma a été créé
        self.assertEqual(Schema.objects.count(), 1)


class VerifierViewsTest(TestCase):
    """Tests pour les vues Verifier"""
    
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='verifier',
            phone_number='+243333333333',
            user_type='verifier',
            password='testpass123',
            is_active=True,
            is_trust_anchor=True
        )
        
        # Créer un DID pour le verifier
        private, public = SSICrypto.generate_key_pair()
        self.did = DID.objects.create(
            did=SSICrypto.generate_did_from_public_key(public),
            did_document={},
            public_key=public,
            private_key_encrypted=SSICrypto.encrypt_private_key(private, "verifierpass"),
            user=self.user
        )
    
    def test_verifier_dashboard_requires_trust_anchor(self):
        """Test que le dashboard verifier nécessite le statut trust anchor"""
        self.user.is_trust_anchor = False
        self.user.save()
        
        self.client.login(username='verifier', password='testpass123')
        response = self.client.get(reverse('ssi:verifier_dashboard'))
        self.assertEqual(response.status_code, 302)  # Redirect
    
    def test_verifier_dashboard_authenticated(self):
        """Test le dashboard verifier avec utilisateur validé"""
        self.client.login(username='verifier', password='testpass123')
        response = self.client.get(reverse('ssi:verifier_dashboard'))
        self.assertEqual(response.status_code, 200)


class AccountsViewsTest(TestCase):
    """Tests pour les vues d'authentification"""
    
    def setUp(self):
        self.client = Client()
    
    def test_register_get(self):
        """Test la page d'inscription (GET)"""
        response = self.client.get(reverse('accounts:register'))
        self.assertEqual(response.status_code, 200)
    
    def test_register_post(self):
        """Test l'inscription (POST)"""
        response = self.client.post(reverse('accounts:register'), {
            'username': 'newuser',
            'email': 'newuser@test.com',
            'phone_number': '+243444444444',
            'user_type': 'holder',
            'password1': 'testpass123',
            'password2': 'testpass123'
        })
        self.assertEqual(response.status_code, 302)  # Redirect after success
        
        # Vérifier que l'utilisateur a été créé
        self.assertTrue(CustomUser.objects.filter(username='newuser').exists())
    
    def test_login_get(self):
        """Test la page de connexion (GET)"""
        response = self.client.get(reverse('accounts:login'))
        self.assertEqual(response.status_code, 200)
    
    def test_logout(self):
        """Test la déconnexion"""
        user = CustomUser.objects.create_user(
            username='testuser',
            phone_number='+243555555555',
            user_type='holder',
            password='testpass123',
            is_active=True
        )
        
        self.client.login(username='testuser', password='testpass123')
        response = self.client.get(reverse('accounts:logout'))
        self.assertEqual(response.status_code, 302)  # Redirect

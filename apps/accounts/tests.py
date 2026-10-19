"""
Unit tests for accounts app
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from .models import CustomUser
from .validators import InputValidator
from .otp import OTPManager

CustomUser = get_user_model()


class InputValidatorTests(TestCase):
    """Tests for input validation"""
    
    def test_validate_phone_number_valid(self):
        """Test valid phone number validation"""
        phone = "+243123456789"
        result = InputValidator.validate_phone_number(phone)
        self.assertEqual(result, phone)
    
    def test_validate_phone_number_invalid(self):
        """Test invalid phone number validation"""
        # Note: "123456789" (9 chiffres) est accepté au format local DRC et
        # normalisé en +243123456789. Un numéro court/alphabétique est rejeté.
        phone = "1234"
        with self.assertRaises(Exception):
            InputValidator.validate_phone_number(phone)
    
    def test_validate_email_valid(self):
        """Test valid email validation"""
        email = "test@example.com"
        result = InputValidator.validate_email(email)
        self.assertEqual(result, email.lower())
    
    def test_validate_email_invalid(self):
        """Test invalid email validation"""
        email = "invalid-email"
        with self.assertRaises(Exception):
            InputValidator.validate_email(email)
    
    def test_validate_username_valid(self):
        """Test valid username validation"""
        username = "testuser123"
        result = InputValidator.validate_username(username)
        self.assertEqual(result, username)
    
    def test_validate_username_invalid(self):
        """Test invalid username validation"""
        username = "ab"  # Too short
        with self.assertRaises(Exception):
            InputValidator.validate_username(username)
    
    def test_validate_otp_valid(self):
        """Test valid OTP validation"""
        otp = "123456"
        result = InputValidator.validate_otp(otp)
        self.assertEqual(result, otp)
    
    def test_validate_otp_invalid(self):
        """Test invalid OTP validation"""
        otp = "12345"  # Too short
        with self.assertRaises(Exception):
            InputValidator.validate_otp(otp)


class OTPManagerTests(TestCase):
    """Tests for OTP management"""
    
    def test_generate_otp(self):
        """Test OTP generation"""
        user = CustomUser.objects.create_user(
            username='testuser1',
            email='test1@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
        otp = OTPManager.generate_otp(user)
        self.assertEqual(len(otp), 6)
        self.assertTrue(otp.isdigit())
    
    def test_verify_otp_valid(self):
        """Test OTP verification with valid code"""
        user = CustomUser.objects.create_user(
            username='testuser2',
            email='test2@example.com',
            phone_number='+243987654321',
            password='testpass123',
            user_type='holder'
        )
        otp = OTPManager.generate_otp(user)
        result = OTPManager.verify_otp(user, otp)
        self.assertTrue(result)
    
    def test_verify_otp_invalid(self):
        """Test OTP verification with invalid code"""
        user = CustomUser.objects.create_user(
            username='testuser3',
            email='test3@example.com',
            phone_number='+243555555555',
            password='testpass123',
            user_type='holder'
        )
        OTPManager.generate_otp(user)
        result = OTPManager.verify_otp(user, "000000")
        self.assertFalse(result)


class UserModelTests(TestCase):
    """Tests for CustomUser model"""
    
    def test_create_user(self):
        """Test user creation"""
        user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
        self.assertEqual(user.username, 'testuser')
        self.assertEqual(user.user_type, 'holder')
        self.assertFalse(user.is_active)  # Default is False
    
    def test_user_string_representation(self):
        """Test user string representation"""
        user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
        self.assertIn('testuser', str(user))
        self.assertIn('+243123456789', str(user))
    
    def test_can_issue_credentials(self):
        """Test can_issue_credentials method"""
        user = CustomUser.objects.create_user(
            username='issuer',
            email='issuer@example.com',
            phone_number='+243987654321',
            password='issuerpass123',
            user_type='issuer',
            is_trust_anchor=True,
            is_active=True
        )
        self.assertTrue(user.can_issue_credentials())
    
    def test_can_verify_credentials(self):
        """Test can_verify_credentials method"""
        user = CustomUser.objects.create_user(
            username='verifier',
            email='verifier@example.com',
            phone_number='+243555555555',
            password='verifierpass123',
            user_type='verifier',
            is_trust_anchor=True,
            is_active=True
        )
        self.assertTrue(user.can_verify_credentials())

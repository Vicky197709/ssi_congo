"""
Unit tests for admin_dashboard app
"""
from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.urls import reverse
from .models import SystemStats, SecurityAlert

CustomUser = get_user_model()


class AdminDashboardTests(TestCase):
    """Tests for admin dashboard functionality"""
    
    def setUp(self):
        """Set up test client and admin user"""
        self.client = Client()
        self.admin_user = CustomUser.objects.create_user(
            username='admin',
            email='admin@example.com',
            phone_number='+243123456789',
            password='adminpass123',
            user_type='admin',
            is_superuser=True,
            is_staff=True,
            is_active=True
        )
        self.regular_user = CustomUser.objects.create_user(
            username='regular',
            email='regular@example.com',
            phone_number='+243987654321',
            password='regularpass123',
            user_type='holder',
            is_active=True
        )
    
    def test_dashboard_requires_admin(self):
        """Test that dashboard requires admin access"""
        self.client.login(username='regular', password='regularpass123')
        response = self.client.get(reverse('admin_dashboard:dashboard'))
        self.assertEqual(response.status_code, 403)  # Permission denied
    
    def test_dashboard_accessible_to_admin(self):
        """Test that dashboard is accessible to admin"""
        self.client.login(username='admin', password='adminpass123')
        response = self.client.get(reverse('admin_dashboard:dashboard'))
        self.assertEqual(response.status_code, 200)
    
    def test_manage_users_requires_admin(self):
        """Test that user management requires admin access"""
        self.client.login(username='regular', password='regularpass123')
        response = self.client.get(reverse('admin_dashboard:manage_users'))
        self.assertEqual(response.status_code, 403)
    
    def test_manage_users_accessible_to_admin(self):
        """Test that user management is accessible to admin"""
        self.client.login(username='admin', password='adminpass123')
        response = self.client.get(reverse('admin_dashboard:manage_users'))
        self.assertEqual(response.status_code, 200)
    
    def test_activate_user(self):
        """Test user activation"""
        self.client.login(username='admin', password='adminpass123')
        self.regular_user.is_active = False
        self.regular_user.save()
        
        response = self.client.post(reverse('admin_dashboard:manage_users'), {
            'action': 'activate',
            'user_id': self.regular_user.id
        })
        
        self.regular_user.refresh_from_db()
        self.assertTrue(self.regular_user.is_active)
    
    def test_deactivate_user(self):
        """Test user deactivation"""
        self.client.login(username='admin', password='adminpass123')
        
        response = self.client.post(reverse('admin_dashboard:manage_users'), {
            'action': 'deactivate',
            'user_id': self.regular_user.id
        })
        
        self.regular_user.refresh_from_db()
        self.assertFalse(self.regular_user.is_active)


class SystemStatsTests(TestCase):
    """Tests for system statistics"""
    
    def test_create_system_stats(self):
        """Test system stats creation"""
        stats = SystemStats.objects.create(
            total_users=100,
            active_users=80,
            total_dids=50,
            total_credentials=200,
            active_credentials=180,
            revoked_credentials=20,
            total_presentations=150
        )
        self.assertEqual(stats.total_users, 100)
        self.assertEqual(stats.active_users, 80)


class SecurityAlertTests(TestCase):
    """Tests for security alerts"""
    
    def setUp(self):
        """Set up test user"""
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            phone_number='+243123456789',
            password='testpass123',
            user_type='holder'
        )
    
    def test_create_security_alert(self):
        """Test security alert creation"""
        alert = SecurityAlert.objects.create(
            title='Test Alert',
            description='This is a test security alert',
            severity='medium',
            user=self.user
        )
        self.assertEqual(alert.title, 'Test Alert')
        self.assertEqual(alert.status, 'open')
    
    def test_resolve_security_alert(self):
        """Test security alert resolution"""
        alert = SecurityAlert.objects.create(
            title='Test Alert',
            description='This is a test security alert',
            severity='medium',
            user=self.user
        )
        alert.status = 'resolved'
        alert.save()
        self.assertEqual(alert.status, 'resolved')
